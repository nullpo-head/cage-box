/**
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 **/
use anyhow::{Context, Result, anyhow, bail};
use log::{debug, trace, warn};
use nix::errno::Errno;
use nix::fcntl::{FcntlArg, SealFlag, fcntl};
use nix::sys::memfd::{MemFdCreateFlag, memfd_create};
use nix::sys::ptrace;
use nix::sys::signal::Signal;
use nix::sys::stat::{FileStat, fstat};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{Pid, dup, read, write};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::fs;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use crate::rules::{FdBackedPath, FdBackedPathFlags};
use crate::seccomp::{copy_process_string, get_process_credentials, get_process_cwd};
use crate::sys_util::EffectiveUidGid;

const RESERVED_TARGET_FD_CEILING: i32 = 4095;
const EXEC_MEMFD_CACHE_LIMIT_BYTES: u64 = 300 * 1024 * 1024;
const EXEC_MEMFD_CACHE_MAX_ENTRIES: usize = 4096;
const MEMFD_PATH_CACHE_MAX_ENTRIES: usize = 1024;
// Linux internal restart pseudo-errno values can appear in ptrace syscall-exit
// stops, but libc does not expose them as public errno constants.
const ERESTARTSYS: i64 = 512;
const ERESTARTNOINTR: i64 = 513;
const ERESTARTNOHAND: i64 = 514;
const ERESTART_RESTARTBLOCK: i64 = 516;

/// Shared state used by the ptrace and seccomp-notify monitors to complete a
/// rewritten `execve` as `execveat` with an injected executable FD.
#[derive(Clone)]
pub struct ExecRewriteState {
    pending: Arc<Mutex<HashMap<u32, PendingExec>>>,
    memfd_cache: Arc<Mutex<ExecMemfdCache>>,
    /// Recent memfd identity -> original executable path, so readlink of a
    /// memfd-backed `/proc/<pid>/exe` can report the real path.
    memfd_paths: Arc<Mutex<MemfdPathCache>>,
    /// Thread groups whose exec rewrite currently owns a reserved target FD.
    fd_reservations: Arc<Mutex<HashSet<u32>>>,
}

impl Default for ExecRewriteState {
    fn default() -> Self {
        Self::new()
    }
}

impl ExecRewriteState {
    /// Creates an empty rewrite state.
    pub fn new() -> Self {
        Self {
            pending: Arc::default(),
            memfd_cache: Arc::new(Mutex::new(ExecMemfdCache::new(
                EXEC_MEMFD_CACHE_LIMIT_BYTES,
                EXEC_MEMFD_CACHE_MAX_ENTRIES,
            ))),
            memfd_paths: Arc::new(Mutex::new(MemfdPathCache::new(
                MEMFD_PATH_CACHE_MAX_ENTRIES,
            ))),
            fd_reservations: Arc::default(),
        }
    }

    #[cfg(test)]
    fn new_with_memfd_cache_limit(cache_limit_bytes: u64) -> Self {
        Self::new_with_memfd_cache_limits(cache_limit_bytes, EXEC_MEMFD_CACHE_MAX_ENTRIES)
    }

    #[cfg(test)]
    fn new_with_memfd_cache_limits(cache_limit_bytes: u64, max_entries: usize) -> Self {
        Self {
            pending: Arc::default(),
            memfd_cache: Arc::new(Mutex::new(ExecMemfdCache::new(
                cache_limit_bytes,
                max_entries,
            ))),
            memfd_paths: Arc::new(Mutex::new(MemfdPathCache::new(
                MEMFD_PATH_CACHE_MAX_ENTRIES,
            ))),
            fd_reservations: Arc::default(),
        }
    }

    /// Remembers that a memfd identified by `(dev, ino)` is a private copy of
    /// the executable at `path`, so a later readlink of the memfd-backed exe
    /// link can report `path` instead of the synthetic `/memfd:... (deleted)`.
    pub fn record_memfd_path(&self, dev: u64, ino: u64, path: PathBuf) {
        self.memfd_paths
            .lock()
            .expect("memfd path cache mutex poisoned")
            .record(MemfdPathKey { dev, ino }, path);
    }

    /// Returns the original executable path for a remembered memfd in a LRU manner.
    /// Also refreshes its access recency.
    pub fn lookup_memfd_path(&self, dev: u64, ino: u64) -> Option<PathBuf> {
        self.memfd_paths
            .lock()
            .expect("memfd path cache mutex poisoned")
            .lookup(MemfdPathKey { dev, ino })
    }

    /// Looks up the pending rewritten exec for `tid`.
    pub fn with_pending<R>(&self, tid: u32, f: impl FnOnce(&PendingExec) -> R) -> Option<R> {
        let pending = self.pending.lock().expect("exec rewrite mutex poisoned");
        pending.get(&tid).map(f)
    }

    fn insert(&self, tid: u32, exec: PendingExec) {
        self.pending
            .lock()
            .expect("exec rewrite mutex poisoned")
            .insert(tid, exec);
    }

    fn remove(&self, tid: u32) -> Option<PendingExec> {
        self.pending
            .lock()
            .expect("exec rewrite mutex poisoned")
            .remove(&tid)
    }

    /// Runs an ordinary seccomp FD injection unless `tgid` has reserved an FD
    /// for an exec rewrite.
    ///
    /// The lock remains held during `inject` so an injection already in
    /// progress completes before ptrace scans the target FD table.
    pub fn try_inject_ordinary_fd<R>(&self, tgid: u32, inject: impl FnOnce() -> R) -> Option<R> {
        let reservations = self
            .fd_reservations
            .lock()
            .expect("FD reservation mutex poisoned");
        if reservations.contains(&tgid) {
            return None;
        }
        let result = inject();
        drop(reservations);
        Some(result)
    }

    fn begin_fd_reservation(&self, tgid: u32) {
        self.fd_reservations
            .lock()
            .expect("FD reservation mutex poisoned")
            .insert(tgid);
    }

    fn end_fd_reservation(&self, tgid: u32) {
        self.fd_reservations
            .lock()
            .expect("FD reservation mutex poisoned")
            .remove(&tgid);
    }

    /// Returns a memfd copy of `executable`, refreshing the cache if the source
    /// file identity or change metadata no longer matches.
    pub fn executable_memfd(
        &self,
        executable: &FdBackedPath,
        open_source: impl FnOnce() -> Result<OwnedFd>,
    ) -> Result<OwnedFd> {
        let signature = ExecutableStat::from_stat(fstat(executable.fd().as_raw_fd())?);
        self.memfd_cache
            .lock()
            .expect("exec memfd cache mutex poisoned")
            .get_or_insert(signature, open_source)
    }
}

/// File metadata used to detect stale executable memfd cache entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExecutableStat {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

impl ExecutableStat {
    fn from_stat(stat: FileStat) -> Self {
        Self {
            dev: stat.st_dev,
            ino: stat.st_ino,
            size: stat.st_size.max(0) as u64,
            mtime_sec: stat.st_mtime,
            mtime_nsec: stat.st_mtime_nsec,
            ctime_sec: stat.st_ctime,
            ctime_nsec: stat.st_ctime_nsec,
        }
    }

    fn same_file(&self, other: &Self) -> bool {
        self.dev == other.dev && self.ino == other.ino
    }
}

struct ExecMemfdCache {
    entries: VecDeque<CachedExecMemfd>,
    total_size: u64,
    limit: u64,
    max_entries: usize,
}

/// Cached private memfd owned by the monitor. Entries are matched by source
/// file identity plus change metadata so stale executable contents are
/// refreshed before reuse.
struct CachedExecMemfd {
    signature: ExecutableStat,
    size: u64,
    fd: OwnedFd,
}

impl CachedExecMemfd {
    fn size(&self) -> u64 {
        self.size
    }
}

impl ExecMemfdCache {
    fn new(limit: u64, max_entries: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            total_size: 0,
            limit,
            max_entries,
        }
    }

    fn get_or_insert(
        &mut self,
        signature: ExecutableStat,
        open_source: impl FnOnce() -> Result<OwnedFd>,
    ) -> Result<OwnedFd> {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|entry| entry.signature.same_file(&signature))
        {
            let entry = self.entries.remove(pos).expect("cache index disappeared");
            if entry.signature == signature {
                let fd = dup_owned(&entry.fd)?;
                self.entries.push_back(entry);
                return Ok(fd);
            }
            self.total_size = self.total_size.saturating_sub(entry.size());
        }

        let source = open_source()?;
        let source_signature = ExecutableStat::from_stat(fstat(source.as_raw_fd())?);
        let memfd = copy_executable_to_memfd(&source, source_signature.size)?;
        let source_after_copy = ExecutableStat::from_stat(fstat(source.as_raw_fd())?);
        let copied_size = fstat(memfd.as_raw_fd())?.st_size.max(0) as u64;
        validate_executable_copy(source_signature, source_after_copy, copied_size)?;
        let result = dup_owned(&memfd)?;
        if copied_size <= self.limit {
            self.total_size = self.total_size.saturating_add(copied_size);
            self.entries.push_back(CachedExecMemfd {
                signature: source_signature,
                size: copied_size,
                fd: memfd,
            });
            self.evict_over_limit();
        }
        Ok(result)
    }

    fn evict_over_limit(&mut self) {
        while self.total_size > self.limit || self.entries.len() > self.max_entries {
            let Some(entry) = self.entries.pop_front() else {
                self.total_size = 0;
                break;
            };
            self.total_size = self.total_size.saturating_sub(entry.size());
        }
    }
}

/// A memfd's filesystem identity, used to recognise the same injected
/// executable when its `/proc/<pid>/exe` link is later read back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MemfdPathKey {
    dev: u64,
    ino: u64,
}

/// Bounded LRU mapping a memfd identity to the original executable path it was
/// copied from. Best-effort: on eviction or inode reuse, readlink simply falls
/// back to the raw `/memfd:... (deleted)` value.
struct MemfdPathCache {
    entries: VecDeque<(MemfdPathKey, PathBuf)>,
    max_entries: usize,
}

impl MemfdPathCache {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            max_entries,
        }
    }

    fn record(&mut self, key: MemfdPathKey, path: PathBuf) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| *k == key) {
            self.entries.remove(pos);
        }
        self.entries.push_back((key, path));
        while self.entries.len() > self.max_entries {
            self.entries.pop_front();
        }
    }

    fn lookup(&mut self, key: MemfdPathKey) -> Option<PathBuf> {
        let pos = self.entries.iter().position(|(k, _)| *k == key)?;
        let entry = self.entries.remove(pos).expect("cache index disappeared");
        let path = entry.1.clone();
        self.entries.push_back(entry);
        Some(path)
    }
}

fn dup_owned(fd: &OwnedFd) -> Result<OwnedFd> {
    let duplicated = dup(fd.as_raw_fd()).context("failed to duplicate executable memfd")?;
    // SAFETY: dup returns a new file descriptor owned by this process.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicated) })
}

fn copy_executable_to_memfd(source: &OwnedFd, expected_size: u64) -> Result<OwnedFd> {
    let memfd = create_executable_memfd()?;
    let mut buffer = [0u8; 64 * 1024];
    let mut remaining = expected_size;
    while remaining != 0 {
        let requested = usize::try_from(remaining.min(buffer.len() as u64))
            .expect("bounded read size must fit usize");
        let bytes = read(source.as_raw_fd(), &mut buffer[..requested])
            .context("failed to read executable")?;
        if bytes == 0 {
            bail!("source executable shrank while being copied");
        }
        write_all_fd(&memfd, &buffer[..bytes])?;
        remaining -= bytes as u64;
    }
    seal_executable_memfd(&memfd)?;
    Ok(memfd)
}

/// Creates a sealed executable memfd containing generated trampoline bytes.
pub(crate) fn executable_memfd_from_bytes(bytes: &[u8]) -> Result<OwnedFd> {
    let memfd = create_executable_memfd()?;
    write_all_fd(&memfd, bytes)?;
    seal_executable_memfd(&memfd)?;
    Ok(memfd)
}

fn create_executable_memfd() -> Result<OwnedFd> {
    let name = CString::new("cage-box-exec").expect("static memfd name cannot contain NUL");
    memfd_create(
        name.as_c_str(),
        MemFdCreateFlag::MFD_CLOEXEC | MemFdCreateFlag::MFD_ALLOW_SEALING,
    )
    .context("failed to create executable memfd")
}

fn seal_executable_memfd(memfd: &OwnedFd) -> Result<()> {
    fcntl(
        memfd.as_raw_fd(),
        FcntlArg::F_ADD_SEALS(
            SealFlag::F_SEAL_WRITE
                | SealFlag::F_SEAL_GROW
                | SealFlag::F_SEAL_SHRINK
                | SealFlag::F_SEAL_SEAL,
        ),
    )
    .context("failed to seal executable memfd")?;
    Ok(())
}

fn validate_executable_copy(
    source_before: ExecutableStat,
    source_after: ExecutableStat,
    copied_size: u64,
) -> Result<()> {
    if source_before != source_after {
        return Err(Errno::ETXTBSY).context("source executable changed while being copied");
    }
    if copied_size != source_before.size {
        return Err(Errno::ETXTBSY).context("executable memfd size changed while being copied");
    }
    Ok(())
}

fn write_all_fd(fd: &OwnedFd, mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        let written = write(fd, bytes).context("failed to write executable memfd")?;
        if written == 0 {
            bail!("short write while copying executable into memfd");
        }
        bytes = &bytes[written..];
    }
    Ok(())
}

/// Pending rewritten executable state. The stored FD-backed path is the exact
/// object opened before register rewrite and later injected by seccomp notify.
pub struct PendingExec {
    /// Remote FD number reserved for the injected executable.
    pub reserved_fd: i32,
    /// Executable object to inject into the target.
    pub executable: FdBackedPath,
    /// Path bytes passed to the original `execve`, preserved for script argv.
    pub invoked_path: PathBuf,
    notified: AtomicBool,
    suppress_signal: AtomicBool,
}

impl PendingExec {
    fn new(reserved_fd: i32, executable: FdBackedPath, invoked_path: PathBuf) -> Self {
        Self {
            reserved_fd,
            executable,
            invoked_path,
            notified: AtomicBool::new(false),
            suppress_signal: AtomicBool::new(false),
        }
    }

    /// Marks that seccomp notify has observed the rewritten `execveat`.
    pub fn mark_notified(&self) {
        self.notified.store(true, Ordering::SeqCst);
    }

    fn was_notified(&self) -> bool {
        self.notified.load(Ordering::SeqCst)
    }

    fn suppress_signal(&self) {
        self.suppress_signal.store(true, Ordering::SeqCst);
    }

    fn take_suppress_signal(&self) -> bool {
        self.suppress_signal.swap(false, Ordering::SeqCst)
    }
}

/// Information copied from the stopped `execve` caller before rewriting it.
struct ExecRequest {
    caller: Pid,
    path: PathBuf,
    empty_path_addr: u64,
    regs: libc::user_regs_struct,
}

/// Ptrace-only state for one exec rewrite, keyed by the caller's thread group.
/// `interrupted_siblings` records which TIDs received `PTRACE_INTERRUPT`; it
/// deliberately does not track whether each task has reached a ptrace stop.
struct ExecRewrite {
    caller: Pid,
    interrupted_siblings: HashSet<Pid>,
    original_exec_regs: libc::user_regs_struct,
}

/// Receives the root child's status after all traced descendants have exited.
pub struct PtraceStatusReceiver {
    rx: mpsc::Receiver<WaitStatus>,
}

impl PtraceStatusReceiver {
    /// Polls for the final root status without blocking.
    pub fn try_recv(&self) -> Option<WaitStatus> {
        match self.rx.try_recv() {
            Ok(status) => Some(status),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(WaitStatus::Exited(Pid::from_raw(-1), 1)),
        }
    }

    /// Waits until the root and all traced descendants have exited.
    pub fn recv(&self) -> Result<WaitStatus> {
        self.rx
            .recv()
            .context("ptrace monitor exited without reporting child status")
    }
}

/// Ptrace-side owner of wait events while exec rewriting is enabled.
struct PtraceExecSupervisor {
    /// Root child originally forked by Cage Box.
    root: Pid,
    /// Pending exec rewrite records shared with the seccomp-notify monitor.
    shared: ExecRewriteState,
    /// One-shot channel used to report the retained root status after all
    /// tracees exit.
    status_tx: mpsc::Sender<WaitStatus>,
    /// Denied syscall results awaiting their tracee's syscall-exit stop.
    pending_denials: HashMap<Pid, i32>,
    /// Active exec rewrites, keyed by thread group.
    exec_rewrites: HashMap<u32, ExecRewrite>,
    /// Exit status of the original target, retained while traced descendants live.
    root_exit_status: Option<WaitStatus>,
}

/// Starts the ptrace exec supervisor and returns its final-status receiver.
pub fn start_ptrace_monitor(root: Pid, shared: ExecRewriteState) -> Result<PtraceStatusReceiver> {
    let (status_tx, rx) = mpsc::channel();
    let (ready_tx, ready_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut supervisor = PtraceExecSupervisor {
            root,
            shared,
            status_tx,
            pending_denials: HashMap::new(),
            exec_rewrites: HashMap::new(),
            root_exit_status: None,
        };
        let seize_result = supervisor.seize_root();
        let _ = ready_tx.send(
            seize_result
                .as_ref()
                .map(|_| ())
                .map_err(|e| format!("{e:#}")),
        );
        if let Err(e) = seize_result {
            warn!("ptrace exec supervisor failed to start: {e:#}");
            supervisor.tell_exit_status(WaitStatus::Exited(root, 1));
            return;
        }
        if let Err(e) = supervisor.run() {
            warn!("ptrace exec supervisor failed: {e:#}");
            supervisor.tell_exit_status(WaitStatus::Exited(root, 1));
        }
    });
    ready_rx
        .recv()
        .context("ptrace exec supervisor did not report startup status")?
        .map_err(|e| anyhow!(e))?;
    Ok(PtraceStatusReceiver { rx })
}

impl PtraceExecSupervisor {
    fn seize_root(&self) -> Result<()> {
        let options = ptrace::Options::PTRACE_O_TRACESECCOMP
            | ptrace::Options::PTRACE_O_TRACEEXEC
            | ptrace::Options::PTRACE_O_TRACECLONE
            | ptrace::Options::PTRACE_O_TRACEFORK
            | ptrace::Options::PTRACE_O_TRACEVFORK
            | ptrace::Options::PTRACE_O_TRACESYSGOOD
            | ptrace::Options::PTRACE_O_EXITKILL;
        ptrace::seize(self.root, options).context("failed to ptrace-seize child")
    }

    fn run(&mut self) -> Result<()> {
        loop {
            let status = match waitpid(Pid::from_raw(-1), Some(WaitPidFlag::__WALL)) {
                Ok(status) => status,
                Err(Errno::ECHILD) => {
                    let status = self.root_exit_status.take().ok_or_else(|| {
                        anyhow!("all ptrace tracees exited without a root child status")
                    })?;
                    self.tell_exit_status(status);
                    return Ok(());
                }
                Err(e) => return Err(e).context("ptrace waitpid failed"),
            };
            self.handle_status(status)?;
        }
    }

    fn handle_status(&mut self, status: WaitStatus) -> Result<()> {
        trace!("ptrace status: {status:?}");
        match status {
            WaitStatus::Exited(pid, _) | WaitStatus::Signaled(pid, _, _) => {
                self.cleanup_exited_tracee(pid);
                if pid == self.root && self.root_exit_status.is_none() {
                    self.root_exit_status = Some(status);
                }
                return Ok(());
            }
            WaitStatus::PtraceEvent(pid, Signal::SIGTRAP, event)
                if event == libc::PTRACE_EVENT_STOP && self.is_interrupted_sibling(pid) =>
            {
                // Keep an interrupt stop pending until this exec succeeds or fails.
            }
            WaitStatus::PtraceEvent(pid, _sig, event) if event == libc::PTRACE_EVENT_SECCOMP => {
                self.handle_seccomp_event(pid)?;
            }
            WaitStatus::PtraceEvent(pid, _sig, event) if event == libc::PTRACE_EVENT_EXEC => {
                let pre_exec_tid = ptrace::getevent(pid).context("failed to get pre-exec TID")?;
                let pre_exec_tid = (pre_exec_tid != 0).then(|| Pid::from_raw(pre_exec_tid as i32));
                self.cleanup_successful_exec(pid, pre_exec_tid);
                self.continue_syscall(pid, None)?;
            }
            WaitStatus::PtraceEvent(pid, sig, event)
                if event == libc::PTRACE_EVENT_STOP && sig != Signal::SIGTRAP =>
            {
                listen_group_stop(pid)?;
            }
            WaitStatus::PtraceEvent(pid, _sig, _event) => {
                self.continue_syscall(pid, None)?;
            }
            WaitStatus::PtraceSyscall(pid) => {
                if let Some(errno) = self.pending_denials.remove(&pid) {
                    let mut regs =
                        ptrace::getregs(pid).context("failed to get denied syscall regs")?;
                    regs.rax = (-(errno as i64)) as u64;
                    ptrace::setregs(pid, regs).context("failed to set denied syscall result")?;
                    self.continue_syscall(pid, None)?;
                    return Ok(());
                }

                let pending_state = self
                    .shared
                    .with_pending(pid.as_raw() as u32, |pending| pending.was_notified());
                if let Some(was_notified) = pending_state {
                    // Rewritten exec state is driven by actual ptrace stops,
                    // not by an entry/exit toggle. PTRACE_EVENT_SECCOMP fires
                    // before the rewritten execveat enters the kernel, seccomp
                    // notify later marks the pending exec as notified, and this
                    // syscall-stop path observes outcomes after that continue.
                    //
                    // A signal can interrupt execveat after FD injection. Linux
                    // then reports an internal ERESTART* pseudo-result, delivers
                    // a signal stop, and retries the same syscall with another
                    // seccomp notification. The pending entry must survive that
                    // restart; otherwise the retry looks like an organic
                    // execveat. We also suppress the delivered signal once so
                    // user code in the old image cannot run while the rewrite
                    // transaction may still own interrupt-stopped siblings and
                    // an FD reservation.
                    let regs = ptrace::getregs(pid).context("failed to get syscall-stop regs")?;
                    match classify_execveat_stop(was_notified, regs.orig_rax, regs.rax) {
                        ExecveatStop::Restarted => {
                            self.shared.with_pending(pid.as_raw() as u32, |pending| {
                                pending.suppress_signal()
                            });
                        }
                        ExecveatStop::Failed => {
                            let failed_exec_return_regs =
                                self.failed_exec_return_regs(pid, regs)?;
                            self.shared
                                .remove(pid.as_raw() as u32)
                                .ok_or_else(|| anyhow!("failed exec rewrite state disappeared"))?;
                            // The injected memfd, if any, intentionally remains
                            // open in the old image. It is sealed against cache
                            // corruption, but remains readable even for an
                            // execute-only policy. Repeated failed execs can
                            // also consume target FD slots. Closing it through
                            // ptrace requires another multi-stop state.
                            ptrace::setregs(pid, failed_exec_return_regs)
                                .context("failed to restore failed exec registers")?;
                            self.release_exec_rewrite(pid);
                            self.continue_syscall(pid, None)?;
                            return Ok(());
                        }
                        ExecveatStop::Unrelated => {}
                    }
                }
                self.continue_syscall(pid, None)?;
            }
            WaitStatus::Stopped(pid, sig) => {
                let suppress_signal = self
                    .shared
                    .with_pending(pid.as_raw() as u32, |pending| {
                        pending.take_suppress_signal()
                    })
                    .unwrap_or(false);
                // TODO: Preserve `sig` and redeliver it if the rewritten
                // execveat eventually fails instead of replacing the process.
                self.continue_syscall(pid, (!suppress_signal).then_some(sig))?;
            }
            WaitStatus::StillAlive | WaitStatus::Continued(_) => {}
        }
        Ok(())
    }

    fn handle_seccomp_event(&mut self, pid: Pid) -> Result<()> {
        let regs = ptrace::getregs(pid).context("failed to get tracee registers")?;
        if regs.orig_rax != libc::SYS_execve as u64 {
            self.continue_syscall(pid, None)?;
            return Ok(());
        }

        let tgid = match crate::seccomp::get_process_tgid(pid.as_raw() as u32) {
            Ok(tgid) => tgid,
            Err(e) => {
                return self
                    .fail_exec_preparation(pid, anyhow!("failed to read tgid for {pid}: {e:?}"));
            }
        };
        // Exec exclusion is keyed by TGID intentionally: sibling threads share
        // the FD table whose high descriptor is being reserved. Check before
        // reading pathname memory so every competing exec returns EBUSY.
        if self.exec_rewrites.contains_key(&tgid) {
            self.deny_current_syscall(pid, libc::EBUSY)
                .context("failed to deny concurrent execve")?;
            self.continue_syscall(pid, None)?;
            return Ok(());
        }
        let request = match self.make_exec_request(pid, regs) {
            Ok(request) => request,
            Err(e) => return self.fail_exec_preparation(pid, e),
        };
        if let Err(e) = self.start_exec_rewrite(tgid, request) {
            return self.fail_exec_preparation(pid, e);
        }
        Ok(())
    }

    fn fail_exec_preparation(&mut self, pid: Pid, error: anyhow::Error) -> Result<()> {
        debug!("execve rewrite skipped for pid {pid}: {error:#}");
        let errno = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<Errno>())
            .copied()
            .unwrap_or(Errno::EPERM);
        self.deny_current_syscall(pid, errno as i32)
            .context("failed to deny execve after rewrite preparation failure")?;
        self.continue_syscall(pid, None)
    }

    fn deny_current_syscall(&mut self, pid: Pid, errno: i32) -> Result<()> {
        let mut regs = ptrace::getregs(pid).context("failed to get syscall-denial registers")?;
        regs.orig_rax = u64::MAX;
        regs.rax = (-(errno as i64)) as u64;
        ptrace::setregs(pid, regs).context("failed to skip denied syscall")?;
        self.pending_denials.insert(pid, errno);
        Ok(())
    }

    fn make_exec_request(&self, pid: Pid, regs: libc::user_regs_struct) -> Result<ExecRequest> {
        let path_bytes = copy_process_string(pid.as_raw() as u32, regs.rdi)
            .map_err(|e| anyhow!("failed to copy execve path from target: {e:?}"))?;
        let empty_path_addr = regs
            .rdi
            .checked_add(path_bytes.len() as u64)
            .ok_or_else(|| anyhow!("execve path pointer overflow"))?;
        let path = PathBuf::from(std::ffi::OsString::from_vec(path_bytes));

        Ok(ExecRequest {
            caller: pid,
            path,
            empty_path_addr,
            regs,
        })
    }

    fn start_exec_rewrite(&mut self, tgid: u32, request: ExecRequest) -> Result<()> {
        let executable = open_executable_for_target(request.caller, request.path.clone())?;
        let interrupted_siblings = list_task_tids(tgid)?
            .into_iter()
            .filter(|tid| *tid != request.caller)
            .collect::<HashSet<_>>();
        for sibling in &interrupted_siblings {
            if let Err(e) = ptrace::interrupt(*sibling)
                && e != Errno::ESRCH
            {
                debug!("could not interrupt sibling thread {sibling}: {e}");
            }
        }

        self.shared.begin_fd_reservation(tgid);
        let reserved_fd = match reserve_target_fd(request.caller) {
            Ok(reserved_fd) => reserved_fd,
            Err(e) => {
                self.shared.end_fd_reservation(tgid);
                self.continue_interrupted_siblings(&interrupted_siblings);
                return Err(e);
            }
        };

        let mut regs = request.regs;
        regs.orig_rax = libc::SYS_execveat as u64;
        regs.rax = libc::SYS_execveat as u64;
        regs.rdi = reserved_fd as u64;
        regs.rsi = request.empty_path_addr;
        regs.rdx = request.regs.rsi;
        regs.r10 = request.regs.rdx;
        regs.r8 = libc::AT_EMPTY_PATH as u64;
        if let Err(e) = ptrace::setregs(request.caller, regs) {
            self.shared.end_fd_reservation(tgid);
            self.continue_interrupted_siblings(&interrupted_siblings);
            return Err(e).context("failed to rewrite execve registers");
        }
        self.shared.insert(
            request.caller.as_raw() as u32,
            PendingExec::new(reserved_fd, executable, request.path),
        );
        self.exec_rewrites.insert(
            tgid,
            ExecRewrite {
                caller: request.caller,
                interrupted_siblings,
                original_exec_regs: request.regs,
            },
        );
        self.continue_syscall(request.caller, None)
    }

    fn release_exec_rewrite(&mut self, caller: Pid) {
        let Some(tgid) = self
            .exec_rewrites
            .iter()
            .find_map(|(tgid, rewrite)| (rewrite.caller == caller).then_some(*tgid))
        else {
            return;
        };
        let rewrite = self
            .exec_rewrites
            .remove(&tgid)
            .expect("exec rewrite disappeared");
        self.shared.end_fd_reservation(tgid);
        self.continue_interrupted_siblings(&rewrite.interrupted_siblings);
    }

    fn failed_exec_return_regs(
        &self,
        caller: Pid,
        failed_execveat_regs: libc::user_regs_struct,
    ) -> Result<libc::user_regs_struct> {
        let original_exec_regs = self
            .exec_rewrites
            .values()
            .find_map(|rewrite| (rewrite.caller == caller).then_some(rewrite.original_exec_regs))
            .ok_or_else(|| anyhow!("ptrace exec rewrite state disappeared"))?;
        Ok(restore_failed_exec_registers(
            original_exec_regs,
            failed_execveat_regs,
        ))
    }

    fn continue_interrupted_siblings(&self, siblings: &HashSet<Pid>) {
        for sibling in siblings {
            // The task may still be running or may already have exited. A
            // delayed interrupt stop is resumed by the normal event loop after
            // the exec record has been removed.
            if let Err(e) = ptrace::syscall(*sibling, None)
                && e != Errno::ESRCH
                && e != Errno::EBUSY
            {
                warn!("failed to continue interrupted sibling {sibling}: {e}");
            }
        }
    }

    fn is_interrupted_sibling(&self, pid: Pid) -> bool {
        self.exec_rewrites
            .values()
            .any(|rewrite| rewrite.interrupted_siblings.contains(&pid))
    }

    fn cleanup_successful_exec(&mut self, pid: Pid, pre_exec_tid: Option<Pid>) {
        // A successful exec from a non-leader destroys the other threads and
        // adopts the thread-group leader TID. The event therefore arrives as
        // `pid`, while the pending rewrite is keyed by the caller's former TID,
        // reported through PTRACE_GETEVENTMSG as `pre_exec_tid`.
        pre_exec_tid
            .and_then(|pre_exec_tid| self.shared.remove(pre_exec_tid.as_raw() as u32))
            .or_else(|| self.shared.remove(pid.as_raw() as u32));
        let caller = pre_exec_tid.unwrap_or(pid);
        let event_tgid = pid.as_raw() as u32;
        let rewrite = self
            .exec_rewrites
            .remove(&event_tgid)
            .map(|rewrite| (event_tgid, rewrite))
            .or_else(|| {
                let tgid = self.exec_rewrites.iter().find_map(|(tgid, rewrite)| {
                    (rewrite.caller == caller || rewrite.caller == pid).then_some(*tgid)
                })?;
                self.exec_rewrites
                    .remove(&tgid)
                    .map(|rewrite| (tgid, rewrite))
            });
        if let Some((tgid, rewrite)) = rewrite {
            self.shared.end_fd_reservation(tgid);
            for sibling in rewrite.interrupted_siblings {
                self.pending_denials.remove(&sibling);
            }
        }
        if let Some(pre_exec_tid) = pre_exec_tid {
            self.pending_denials.remove(&pre_exec_tid);
        }
        self.pending_denials.remove(&pid);
    }

    fn cleanup_exited_tracee(&mut self, pid: Pid) {
        self.pending_denials.remove(&pid);
        self.shared.remove(pid.as_raw() as u32);

        if let Some(tgid) = self
            .exec_rewrites
            .iter()
            .find_map(|(tgid, rewrite)| (rewrite.caller == pid).then_some(*tgid))
        {
            if let Some(rewrite) = self.exec_rewrites.remove(&tgid) {
                self.shared.end_fd_reservation(tgid);
                self.continue_interrupted_siblings(&rewrite.interrupted_siblings);
            }
            return;
        }

        for rewrite in self.exec_rewrites.values_mut() {
            rewrite.interrupted_siblings.remove(&pid);
        }
    }

    fn continue_syscall(&self, pid: Pid, sig: Option<Signal>) -> Result<()> {
        // Callers must pass the TID from the ptrace stop currently dispatched
        // by handle_status.
        //
        // Another thread's successful exec can destroy this task after its
        // stop was queued for waitpid but before the supervisor dispatches it.
        match ptrace::syscall(pid, sig) {
            Ok(()) | Err(Errno::ESRCH) => Ok(()),
            Err(e) => Err(e).with_context(|| format!("failed to continue {pid}")),
        }
    }

    fn tell_exit_status(&self, status: WaitStatus) {
        let _ = self.status_tx.send(status);
    }
}

impl Drop for PtraceExecSupervisor {
    fn drop(&mut self) {
        // Any supervisor error is fatal because PTRACE_O_EXITKILL terminates
        // its tracees when this ptracer thread exits. Clear monitor-visible
        // state here; resuming stopped tracees during partial register
        // mutation would be unsafe.
        for (tgid, rewrite) in self.exec_rewrites.drain() {
            self.shared.remove(rewrite.caller.as_raw() as u32);
            self.shared.end_fd_reservation(tgid);
        }
    }
}

fn listen_group_stop(pid: Pid) -> Result<()> {
    // SAFETY: PTRACE_LISTEN takes a tracee TID and ignores both variadic
    // pointer arguments. `pid` is stopped at PTRACE_EVENT_STOP.
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_LISTEN,
            pid.as_raw(),
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        )
    };
    if result == -1 {
        return Err(Errno::last()).context("failed to preserve tracee group stop");
    }
    Ok(())
}

fn restore_failed_exec_registers(
    original_exec_regs: libc::user_regs_struct,
    failed_execveat_regs: libc::user_regs_struct,
) -> libc::user_regs_struct {
    let mut result = original_exec_regs;
    result.rax = failed_execveat_regs.rax;
    result.rip = failed_execveat_regs.rip;
    result
}

#[derive(Debug, PartialEq, Eq)]
enum ExecveatStop {
    /// The stop occurred before notify or does not belong to the rewritten syscall.
    Unrelated,
    /// The kernel will retry the syscall after a signal stop.
    Restarted,
    /// The syscall returned a terminal error.
    Failed,
}

fn classify_execveat_stop(was_notified: bool, orig_rax: u64, rax: u64) -> ExecveatStop {
    if !was_notified
        || orig_rax != libc::SYS_execveat as u64
        || is_negative_result(rax, libc::ENOSYS as i64)
    {
        return ExecveatStop::Unrelated;
    }
    if is_exec_restart_result(rax) {
        ExecveatStop::Restarted
    } else {
        ExecveatStop::Failed
    }
}

fn is_exec_restart_result(rax: u64) -> bool {
    [
        ERESTARTSYS,
        ERESTARTNOINTR,
        ERESTARTNOHAND,
        ERESTART_RESTARTBLOCK,
    ]
    .into_iter()
    .any(|errno| is_negative_result(rax, errno))
}

fn is_negative_result(rax: u64, errno: i64) -> bool {
    rax == (-errno) as u64
}

pub(crate) fn open_executable_for_target(pid: Pid, path: PathBuf) -> Result<FdBackedPath> {
    let pid_raw = pid.as_raw() as u32;
    let tgid = crate::seccomp::get_process_tgid(pid_raw)
        .map_err(|e| anyhow!("failed to read tgid for {pid}: {e:?}"))?;
    let creds = get_process_credentials(pid_raw)
        .map_err(|e| anyhow!("failed to read credentials for {pid}: {e:?}"))?;
    let current_uid = nix::unistd::geteuid().as_raw();
    let current_gid = nix::unistd::getegid().as_raw();

    let _guard = if current_uid != creds.effective_uid || current_gid != creds.effective_gid {
        Some(
            EffectiveUidGid::set(creds.effective_uid, creds.effective_gid)
                .context("failed to switch to target effective credentials")?,
        )
    } else {
        None
    };

    let resolved = if path.is_absolute() {
        path
    } else {
        get_process_cwd(pid_raw).join(path)
    };
    Ok(FdBackedPath::open_for_target(
        &resolved,
        FdBackedPathFlags::NONE,
        tgid,
        pid_raw,
    )?)
}

fn reserve_target_fd(pid: Pid) -> Result<i32> {
    let fd_dir = format!("/proc/{}/fd", pid.as_raw());
    let used = fs::read_dir(&fd_dir)
        .with_context(|| format!("failed to read {fd_dir}"))?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().to_string_lossy().parse::<i32>().ok())
        .collect::<HashSet<_>>();
    let ceiling = target_fd_ceiling(pid)?;
    select_high_unused_fd(&used, ceiling).ok_or_else(|| anyhow!("no free target fd found"))
}

fn target_fd_ceiling(pid: Pid) -> Result<i32> {
    let mut limit = MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: a null new-limit pointer makes prlimit query-only, and `limit`
    // points to writable storage for the returned limit.
    let result = unsafe {
        libc::prlimit(
            pid.as_raw(),
            libc::RLIMIT_NOFILE,
            std::ptr::null(),
            limit.as_mut_ptr(),
        )
    };
    if result == -1 {
        return Err(Errno::last()).context("failed to read target FD limit");
    }
    // SAFETY: successful prlimit initialized the output value.
    let soft_limit = unsafe { limit.assume_init() }.rlim_cur;
    fd_ceiling_from_soft_limit(soft_limit)
}

fn fd_ceiling_from_soft_limit(soft_limit: libc::rlim_t) -> Result<i32> {
    let ceiling = soft_limit
        .saturating_sub(1)
        .min(RESERVED_TARGET_FD_CEILING as libc::rlim_t);
    let ceiling = i32::try_from(ceiling).context("target FD limit does not fit i32")?;
    if ceiling < 3 {
        bail!("target FD limit leaves no reservable descriptor");
    }
    Ok(ceiling)
}

fn select_high_unused_fd(used: &HashSet<i32>, ceiling: i32) -> Option<i32> {
    (3..=ceiling).rev().find(|fd| !used.contains(fd))
}

fn list_task_tids(tgid: u32) -> Result<Vec<Pid>> {
    let task_dir = format!("/proc/{tgid}/task");
    fs::read_dir(&task_dir)
        .with_context(|| format!("failed to read {task_dir}"))?
        .map(|entry| {
            let entry = entry?;
            let name = entry.file_name();
            let tid = name
                .to_string_lossy()
                .parse::<i32>()
                .with_context(|| format!("invalid task id {:?}", name))?;
            Ok(Pid::from_raw(tid))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::fcntl::{OFlag, open};
    use nix::sys::stat::Mode;
    use std::cell::Cell;
    use std::io::{Seek, Write};
    use std::sync::mpsc;
    use std::time::Duration;
    use tempfile::NamedTempFile;

    #[test]
    fn reserve_target_fd_chooses_a_high_fd_for_self() {
        let fd = reserve_target_fd(nix::unistd::getpid()).unwrap();
        assert!(fd >= 3);
    }

    #[test]
    fn select_high_unused_fd_searches_downward() {
        let used = HashSet::from([4095, 4093]);
        assert_eq!(select_high_unused_fd(&used, 4095), Some(4094));
        assert_eq!(select_high_unused_fd(&HashSet::from([3, 4]), 4), None);
    }

    #[test]
    fn reserved_fd_ceiling_respects_low_soft_limit() {
        assert_eq!(fd_ceiling_from_soft_limit(4).unwrap(), 3);
        assert!(fd_ceiling_from_soft_limit(3).is_err());
        assert_eq!(fd_ceiling_from_soft_limit(1_000_000).unwrap(), 4095);
    }

    #[test]
    fn pending_exec_cleanup_waits_for_seccomp_notify() {
        assert_eq!(
            classify_execveat_stop(
                false,
                libc::SYS_execveat as u64,
                (-(libc::EPERM as i64)) as u64,
            ),
            ExecveatStop::Unrelated
        );
    }

    #[test]
    fn pending_exec_cleanup_ignores_restart_results() {
        for errno in [
            ERESTARTSYS,
            ERESTARTNOINTR,
            ERESTARTNOHAND,
            ERESTART_RESTARTBLOCK,
        ] {
            assert_eq!(
                classify_execveat_stop(true, libc::SYS_execveat as u64, (-errno) as u64,),
                ExecveatStop::Restarted,
                "restart errno {errno} should keep pending exec"
            );
        }
    }

    #[test]
    fn pending_exec_restart_suppresses_signal_delivery() {
        assert_eq!(
            classify_execveat_stop(true, libc::SYS_execveat as u64, (-ERESTARTSYS) as u64,),
            ExecveatStop::Restarted
        );
        assert_eq!(
            classify_execveat_stop(
                true,
                libc::SYS_execveat as u64,
                (-(libc::EPERM as i64)) as u64,
            ),
            ExecveatStop::Failed
        );
    }

    #[test]
    fn pending_exec_cleanup_ignores_signal_return_stops() {
        assert_eq!(
            classify_execveat_stop(true, u64::MAX, libc::SYS_execveat as u64),
            ExecveatStop::Unrelated
        );
    }

    #[test]
    fn pending_exec_cleanup_removes_terminal_execveat_failure() {
        assert_eq!(
            classify_execveat_stop(
                true,
                libc::SYS_execveat as u64,
                (-(libc::EPERM as i64)) as u64,
            ),
            ExecveatStop::Failed
        );
    }

    #[test]
    fn failed_exec_restores_original_syscall_registers_and_failure() {
        // SAFETY: user_regs_struct contains only integer register fields, for
        // which the all-zero bit pattern is valid.
        let mut original = unsafe { std::mem::zeroed::<libc::user_regs_struct>() };
        original.orig_rax = libc::SYS_execve as u64;
        original.rdi = 0x1000;
        original.rsi = 0x2000;
        original.rdx = 0x3000;
        // SAFETY: See the comment above.
        let mut failed = unsafe { std::mem::zeroed::<libc::user_regs_struct>() };
        failed.orig_rax = libc::SYS_execveat as u64;
        failed.rax = (-(libc::EFAULT as i64)) as u64;
        failed.rip = 0x4000;
        failed.rdi = 7;
        failed.rsi = 0x1008;
        failed.rdx = 0x2000;

        let restored = restore_failed_exec_registers(original, failed);

        assert_eq!(restored.orig_rax, libc::SYS_execve as u64);
        assert_eq!(restored.rax, (-(libc::EFAULT as i64)) as u64);
        assert_eq!(restored.rip, 0x4000);
        assert_eq!(restored.rdi, 0x1000);
        assert_eq!(restored.rsi, 0x2000);
        assert_eq!(restored.rdx, 0x3000);
    }

    #[test]
    fn exec_reservation_rejects_ordinary_fd_injection() {
        let state = ExecRewriteState::new();
        state.begin_fd_reservation(42);
        assert_eq!(state.try_inject_ordinary_fd(42, || "injected"), None);
        state.end_fd_reservation(42);
        assert_eq!(
            state.try_inject_ordinary_fd(42, || "injected"),
            Some("injected")
        );
    }

    #[test]
    fn exec_reservation_waits_for_in_progress_fd_injection() {
        let state = ExecRewriteState::new();
        let injecting_state = state.clone();
        let (injection_started_tx, injection_started_rx) = mpsc::channel();
        let (finish_injection_tx, finish_injection_rx) = mpsc::channel();
        let injector = std::thread::spawn(move || {
            injecting_state.try_inject_ordinary_fd(42, || {
                injection_started_tx.send(()).unwrap();
                finish_injection_rx.recv().unwrap();
            })
        });
        injection_started_rx.recv().unwrap();

        let blocking_state = state.clone();
        let (blocked_tx, blocked_rx) = mpsc::channel();
        let blocker = std::thread::spawn(move || {
            blocking_state.begin_fd_reservation(42);
            blocked_tx.send(()).unwrap();
        });
        assert!(blocked_rx.recv_timeout(Duration::from_millis(50)).is_err());

        finish_injection_tx.send(()).unwrap();
        assert_eq!(injector.join().unwrap(), Some(()));
        blocked_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        blocker.join().unwrap();
        assert_eq!(state.try_inject_ordinary_fd(42, || ()), None);
    }

    #[test]
    fn supervisor_drop_releases_active_fd_reservation() {
        let shared = ExecRewriteState::new();
        shared.begin_fd_reservation(42);
        let (status_tx, _status_rx) = mpsc::channel();
        // SAFETY: user_regs_struct contains only integer register fields, for
        // which the all-zero bit pattern is valid.
        let original_exec_regs = unsafe { std::mem::zeroed::<libc::user_regs_struct>() };
        let mut exec_rewrites = HashMap::new();
        exec_rewrites.insert(
            42,
            ExecRewrite {
                caller: Pid::from_raw(43),
                interrupted_siblings: HashSet::new(),
                original_exec_regs,
            },
        );
        let supervisor = PtraceExecSupervisor {
            root: Pid::from_raw(43),
            shared: shared.clone(),
            status_tx,
            pending_denials: HashMap::new(),
            exec_rewrites,
            root_exit_status: None,
        };

        drop(supervisor);

        assert_eq!(
            shared.try_inject_ordinary_fd(42, || "injected"),
            Some("injected")
        );
    }

    #[test]
    fn executable_memfd_cache_returns_memfd_copy() {
        let source = named_file_with_contents(b"hello");
        let executable = FdBackedPath::open(source.path(), FdBackedPathFlags::NONE).unwrap();
        let state = ExecRewriteState::new_with_memfd_cache_limit(1024);

        let memfd = state
            .executable_memfd(&executable, || open_owned(&executable))
            .unwrap();

        assert_eq!(read_fd_contents(&memfd), b"hello");
    }

    #[test]
    fn executable_memfd_cache_returns_immutable_memfd() {
        let source = named_file_with_contents(b"hello");
        let executable = FdBackedPath::open(source.path(), FdBackedPathFlags::NONE).unwrap();
        let state = ExecRewriteState::new_with_memfd_cache_limit(1024);

        let memfd = state
            .executable_memfd(&executable, || open_owned(&executable))
            .unwrap();

        assert_eq!(write(&memfd, b"!").unwrap_err(), Errno::EPERM);
    }

    #[test]
    fn executable_memfd_cache_reuses_unchanged_entry() {
        let source = named_file_with_contents(b"first");
        let executable = FdBackedPath::open(source.path(), FdBackedPathFlags::NONE).unwrap();
        let opens = Cell::new(0);
        let state = ExecRewriteState::new_with_memfd_cache_limit(1024);

        let first = state
            .executable_memfd(&executable, || open_owned(&executable))
            .expect("first memfd");
        assert_eq!(read_fd_contents(&first), b"first");

        let cached = state
            .executable_memfd(&executable, || {
                bail!("cache should not reopen unchanged source")
            })
            .expect("cached memfd");
        assert_eq!(read_fd_contents(&cached), b"first");
        assert_eq!(opens.get(), 0);
    }

    #[test]
    fn executable_memfd_cache_evicts_lru_entries_over_limit() {
        let first_source = named_file_with_contents(b"aaaaaa");
        let second_source = named_file_with_contents(b"bbbbbb");
        let first_executable =
            FdBackedPath::open(first_source.path(), FdBackedPathFlags::NONE).unwrap();
        let second_executable =
            FdBackedPath::open(second_source.path(), FdBackedPathFlags::NONE).unwrap();
        let first_reopens = Cell::new(0);
        let state = ExecRewriteState::new_with_memfd_cache_limit(10);

        let first = state
            .executable_memfd(&first_executable, || open_owned(&first_executable))
            .unwrap();
        assert_eq!(read_fd_contents(&first), b"aaaaaa");

        let second = state
            .executable_memfd(&second_executable, || open_owned(&second_executable))
            .unwrap();
        assert_eq!(read_fd_contents(&second), b"bbbbbb");

        let first_again = state
            .executable_memfd(&first_executable, || {
                first_reopens.set(first_reopens.get() + 1);
                open_owned(&first_executable)
            })
            .unwrap();
        assert_eq!(read_fd_contents(&first_again), b"aaaaaa");
        assert_eq!(first_reopens.get(), 1);
    }

    #[test]
    fn executable_memfd_cache_refreshes_stale_stat() {
        let mut source = named_file_with_contents(b"first");
        let executable = FdBackedPath::open(source.path(), FdBackedPathFlags::NONE).unwrap();
        let state = ExecRewriteState::new_with_memfd_cache_limit(1024);

        let first = state
            .executable_memfd(&executable, || open_owned(&executable))
            .expect("first memfd");
        assert_eq!(read_fd_contents(&first), b"first");

        source.as_file_mut().set_len(0).unwrap();
        source.as_file_mut().rewind().unwrap();
        source.write_all(b"second-content").unwrap();
        source.flush().unwrap();

        let refreshed = state
            .executable_memfd(&executable, || open_owned(&executable))
            .expect("refreshed memfd");
        assert_eq!(read_fd_contents(&refreshed), b"second-content");
    }

    #[test]
    fn executable_memfd_cache_does_not_store_entries_larger_than_limit() {
        let source = named_file_with_contents(b"larger-than-limit");
        let executable = FdBackedPath::open(source.path(), FdBackedPathFlags::NONE).unwrap();
        let reopens = Cell::new(0);
        let state = ExecRewriteState::new_with_memfd_cache_limit(4);

        let first = state
            .executable_memfd(&executable, || {
                reopens.set(reopens.get() + 1);
                open_owned(&executable)
            })
            .unwrap();
        assert_eq!(read_fd_contents(&first), b"larger-than-limit");

        let second = state
            .executable_memfd(&executable, || {
                reopens.set(reopens.get() + 1);
                open_owned(&executable)
            })
            .unwrap();
        assert_eq!(read_fd_contents(&second), b"larger-than-limit");
        assert_eq!(reopens.get(), 2);
    }

    #[test]
    fn executable_memfd_cache_evicts_over_entry_limit() {
        let first_source = named_file_with_contents(b"a");
        let second_source = named_file_with_contents(b"b");
        let first_executable =
            FdBackedPath::open(first_source.path(), FdBackedPathFlags::NONE).unwrap();
        let second_executable =
            FdBackedPath::open(second_source.path(), FdBackedPathFlags::NONE).unwrap();
        let first_reopens = Cell::new(0);
        let state = ExecRewriteState::new_with_memfd_cache_limits(1024, 1);

        state
            .executable_memfd(&first_executable, || open_owned(&first_executable))
            .unwrap();
        state
            .executable_memfd(&second_executable, || open_owned(&second_executable))
            .unwrap();
        state
            .executable_memfd(&first_executable, || {
                first_reopens.set(first_reopens.get() + 1);
                open_owned(&first_executable)
            })
            .unwrap();

        assert_eq!(first_reopens.get(), 1);
    }

    #[test]
    fn executable_copy_is_bounded_by_initial_size() {
        let source = named_file_with_contents(b"hello-growing-tail");
        let executable = FdBackedPath::open(source.path(), FdBackedPathFlags::NONE).unwrap();
        let source_fd = open_owned(&executable).unwrap();

        let memfd = copy_executable_to_memfd(&source_fd, 5).unwrap();

        assert_eq!(read_fd_contents(&memfd), b"hello");
    }

    #[test]
    fn executable_copy_validation_rejects_source_or_size_changes() {
        let mut source = named_file_with_contents(b"first");
        let before = ExecutableStat::from_stat(fstat(source.as_raw_fd()).unwrap());
        source.write_all(b"-changed").unwrap();
        source.flush().unwrap();
        let after = ExecutableStat::from_stat(fstat(source.as_raw_fd()).unwrap());

        assert!(validate_executable_copy(before, after, before.size).is_err());
        assert!(validate_executable_copy(before, before, before.size + 1).is_err());
    }

    fn named_file_with_contents(contents: &[u8]) -> NamedTempFile {
        let mut source = NamedTempFile::new().unwrap();
        source.write_all(contents).unwrap();
        source.flush().unwrap();
        source
    }

    fn open_owned(path: &FdBackedPath) -> Result<OwnedFd> {
        let fd = open(
            path.path(),
            OFlag::O_RDONLY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )?;
        // SAFETY: open returns a new file descriptor owned by this process.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn read_fd_contents(fd: &OwnedFd) -> Vec<u8> {
        std::fs::read(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap()
    }

    fn key(dev: u64, ino: u64) -> MemfdPathKey {
        MemfdPathKey { dev, ino }
    }

    #[test]
    fn memfd_path_cache_records_and_looks_up_by_identity() {
        let mut cache = MemfdPathCache::new(4);
        cache.record(key(1, 10), PathBuf::from("/bin/a"));
        cache.record(key(1, 11), PathBuf::from("/bin/b"));

        assert_eq!(cache.lookup(key(1, 10)), Some(PathBuf::from("/bin/a")));
        assert_eq!(cache.lookup(key(1, 11)), Some(PathBuf::from("/bin/b")));
        // A different device with the same inode number is a distinct entry.
        assert_eq!(cache.lookup(key(2, 10)), None);
        assert_eq!(cache.lookup(key(1, 99)), None);
    }

    #[test]
    fn memfd_path_cache_record_updates_existing_entry() {
        let mut cache = MemfdPathCache::new(4);
        cache.record(key(1, 10), PathBuf::from("/bin/old"));
        cache.record(key(1, 10), PathBuf::from("/bin/new"));

        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.lookup(key(1, 10)), Some(PathBuf::from("/bin/new")));
    }

    #[test]
    fn memfd_path_cache_evicts_least_recently_used() {
        let mut cache = MemfdPathCache::new(2);
        cache.record(key(1, 1), PathBuf::from("/a"));
        cache.record(key(1, 2), PathBuf::from("/b"));
        // Touch entry 1 so entry 2 becomes the least recently used.
        assert_eq!(cache.lookup(key(1, 1)), Some(PathBuf::from("/a")));
        // Inserting a third entry evicts entry 2, not the freshly used entry 1.
        cache.record(key(1, 3), PathBuf::from("/c"));

        assert_eq!(cache.lookup(key(1, 2)), None);
        assert_eq!(cache.lookup(key(1, 1)), Some(PathBuf::from("/a")));
        assert_eq!(cache.lookup(key(1, 3)), Some(PathBuf::from("/c")));
    }

    #[test]
    fn exec_rewrite_state_records_and_looks_up_memfd_path() {
        let state = ExecRewriteState::new();
        assert_eq!(state.lookup_memfd_path(7, 42), None);

        state.record_memfd_path(7, 42, PathBuf::from("/usr/bin/real"));
        assert_eq!(
            state.lookup_memfd_path(7, 42),
            Some(PathBuf::from("/usr/bin/real"))
        );
    }
}

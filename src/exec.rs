/**
 * Copyright 2025 Google LLC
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
#[cfg(not(target_arch = "x86_64"))]
compile_error!("ptrace-backed execve interception currently supports only x86_64");

use anyhow::{Context, Result, anyhow, bail};
use libseccomp::{
    ScmpAction, ScmpFilterContext, ScmpNotifReq, ScmpNotifResp, ScmpNotifRespFlags, notify_id_valid,
};
use log::{debug, error, trace, warn};
use nix::{
    fcntl::OFlag,
    sys::{
        memfd::{MemFdCreateFlag, memfd_create},
        ptrace::{self, Options},
        signal::Signal,
        stat::{Mode, fchmod},
        wait::{WaitPidFlag, WaitStatus, waitpid},
    },
    unistd::Pid,
};
use std::{
    collections::{HashMap, HashSet},
    ffi::CString,
    fs,
    io::{Read, Seek, SeekFrom},
    ffi::OsString,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use std::{os::unix::process::CommandExt, process::Command};

use crate::{
    monitor::Policy,
    rules::{FdBackedPath, FdBackedPathFlags, Permissions},
    seccomp::{self, PeekError, copy_process_string},
    sys_util::UnixSocket,
};

const BINPRM_BUF_SIZE: usize = 256;
const BINPRM_MAX_RECURSION: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Shebang {
    interpreter: PathBuf,
    arg: Option<OsString>,
}

#[derive(Debug, Clone)]
struct PendingExec<R: ExecRegisters> {
    policy_path: PathBuf,
    injected_fd: u32,
    original_regs: R,
    inject: PendingExecInject,
    inherited_fd_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
enum PendingExecInject {
    Path(PathBuf),
    Trampoline { original_script: PathBuf },
}

struct ExecState<R: ExecRegisters> {
    pending: Mutex<HashMap<Pid, PendingExec<R>>>,
    inherited_exec_fds: Mutex<HashMap<Pid, HashMap<u32, PathBuf>>>,
    warned_execveat: Mutex<HashSet<Pid>>,
    cage_box_path: PathBuf,
}

#[derive(Clone)]
pub struct ExecSession<R: ExecRegisters = X86_64Registers> {
    state: Arc<ExecState<R>>,
}

impl<R: ExecRegisters> ExecSession<R> {
    pub fn new() -> Self {
        let cage_box_path = std::env::current_exe()
            .expect("failed to resolve current executable")
            .canonicalize()
            .expect("failed to canonicalize current executable");
        Self::new_with_cage_box_path(cage_box_path)
    }

    pub fn new_with_cage_box_path(cage_box_path: PathBuf) -> Self {
        Self {
            state: Arc::new(ExecState::new(cage_box_path)),
        }
    }

    fn cage_box_path(&self) -> &Path {
        &self.state.cage_box_path
    }

    fn insert_pending(&self, pid: Pid, pending: PendingExec<R>) {
        self.state
            .pending
            .lock()
            .expect("pending exec mutex poisoned")
            .insert(pid, pending);
    }

    fn take_pending(&self, pid: Pid) -> Option<PendingExec<R>> {
        self.state
            .pending
            .lock()
            .expect("pending exec mutex poisoned")
            .remove(&pid)
    }

    fn pending(&self, pid: Pid) -> Option<PendingExec<R>> {
        self.state
            .pending
            .lock()
            .expect("pending exec mutex poisoned")
            .get(&pid)
            .cloned()
    }

    fn clear_pid(&self, pid: Pid) {
        let _ = self.take_pending(pid);
        self.state
            .inherited_exec_fds
            .lock()
            .expect("inherited exec fd mutex poisoned")
            .remove(&pid);
        self.state
            .warned_execveat
            .lock()
            .expect("warned execveat mutex poisoned")
            .remove(&pid);
    }

    fn record_inherited_exec_fd(&self, pid: Pid, fd: u32, path: PathBuf) {
        self.state
            .inherited_exec_fds
            .lock()
            .expect("inherited exec fd mutex poisoned")
            .entry(pid)
            .or_default()
            .insert(fd, path);
    }

    pub fn resolve_script_fd_path(&self, pid: u32, requested_path: &Path) -> Option<PathBuf> {
        let fd = parse_script_fd_alias(pid, requested_path)?;
        self.state
            .inherited_exec_fds
            .lock()
            .expect("inherited exec fd mutex poisoned")
            .get(&Pid::from_raw(pid as i32))
            .and_then(|fds| fds.get(&fd).cloned())
    }

    pub fn handle_execveat_notify(
        &self,
        req: &ScmpNotifReq,
        notif_fd: BorrowedFd<'_>,
        policy: &impl Policy,
    ) -> bool {
        if req.data.syscall.as_raw_syscall() != libc::SYS_execveat as i32 {
            return false;
        }
        debug!("handling execveat seccomp notification for pid {}", req.pid);

        let response = self
            .handle_execveat_notify_inner(req, notif_fd, policy)
            .unwrap_or_else(|e| {
                error!("[exec] Failed to handle execveat notification: {e:#}");
                ScmpNotifResp::new_error(
                    req.id,
                    -errno_from_anyhow(&e),
                    ScmpNotifRespFlags::empty(),
                )
            });

        if let Err(e) = response.respond(notif_fd.as_raw_fd()) {
            error!("[exec] Failed to respond to execveat notification: {e}");
        }
        true
    }

    fn handle_execveat_notify_inner(
        &self,
        req: &ScmpNotifReq,
        notif_fd: BorrowedFd<'_>,
        policy: &impl Policy,
    ) -> Result<ScmpNotifResp> {
        notify_id_valid(notif_fd.as_raw_fd(), req.id)
            .map_err(|e| anyhow!("Failed to validate seccomp notification id: {e}"))?;

        let pid = Pid::from_raw(req.pid as i32);
        let pending = match self.pending(pid) {
            Some(pending) => pending,
            None => {
                let mut warned = self
                    .state
                    .warned_execveat
                    .lock()
                    .expect("warned execveat mutex poisoned");
                if warned.insert(pid) {
                    warn!(
                        "execveat is not supported currently. Please report your use case if you need it."
                    );
                }
                return Ok(ScmpNotifResp::new_error(
                    req.id,
                    -libc::ENOSYS,
                    ScmpNotifRespFlags::empty(),
                ));
            }
        };
        trace!(
            "execveat notification for pid {} uses pending path {:?} fd {}",
            pid, pending.policy_path, pending.injected_fd
        );

        let fd_path = FdBackedPath::open(&pending.policy_path, FdBackedPathFlags::NONE)
            .with_context(|| format!("Failed to open exec path {:?}", pending.policy_path))?;
        if !policy.allows_path(&fd_path, Permissions::EXECUTE) {
            trace!(
                "execveat denied by policy for pid {} path {:?}",
                pid, pending.policy_path
            );
            return Ok(ScmpNotifResp::new_error(
                req.id,
                -libc::EPERM,
                ScmpNotifRespFlags::empty(),
            ));
        }

        let opened = match &pending.inject {
            PendingExecInject::Path(path) => copy_exec_target_to_memfd(path)
                .with_context(|| format!("Failed to prepare exec target {:?}", path))?,
            PendingExecInject::Trampoline { original_script } => {
                create_trampoline_memfd(self.cage_box_path(), original_script).with_context(|| {
                    format!("Failed to prepare shebang trampoline for {:?}", original_script)
                })?
            }
        };
        seccomp::addfd_setfd(notif_fd, req.id, opened.as_fd(), pending.injected_fd, 0)
            .with_context(|| "Failed to inject exec fd into the tracee")?;
        trace!(
            "injected exec fd {} for pid {} path {:?}",
            pending.injected_fd, pid, pending.policy_path
        );

        Ok(ScmpNotifResp::new_continue(
            req.id,
            ScmpNotifRespFlags::empty(),
        ))
    }
}

impl<R: ExecRegisters> Default for ExecSession<R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: ExecRegisters> ExecState<R> {
    fn new(cage_box_path: PathBuf) -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            inherited_exec_fds: Mutex::new(HashMap::new()),
            warned_execveat: Mutex::new(HashSet::new()),
            cage_box_path,
        }
    }
}

pub fn setup_ptrace_exec_filter() -> Result<()> {
    let mut filter = ScmpFilterContext::new(ScmpAction::Allow)
        .context("Failed to create ptrace seccomp filter")?;
    filter
        .add_rule(ScmpAction::Trace(0), libc::SYS_execve as i32)
        .context("Failed to trace execve with seccomp")?;
    filter
        .load()
        .context("Failed to load ptrace seccomp filter")?;
    Ok(())
}

pub fn wait_for_child_exit(
    child: Pid,
    ready_socket: &UnixSocket,
    exec_session: Option<ExecSession>,
) -> Result<i32> {
    if let Some(exec_session) = exec_session {
        let mut tracer = ExecTracer::new(RealPtraceOps, exec_session, child);
        tracer.wait_for_initial_stop()?;
        ready_socket.ping()?;
        tracer.resume_root()?;
        tracer.wait_loop()
    } else {
        ready_socket.ping()?;
        match waitpid(child, None).with_context(|| "Failed to wait for child process")? {
            WaitStatus::Exited(_, code) => Ok(code),
            WaitStatus::Signaled(_, signal, _) => {
                debug!("Child signaled: {:?}", signal);
                Ok(1)
            }
            status => bail!("[BUG] unexpected child wait status {status:?}"),
        }
    }
}

pub trait ExecRegisters: Clone + Copy + Send + Sync + std::fmt::Debug + 'static {
    fn is_execve(self) -> bool;
    fn syscall_result(self) -> i64;
    fn execve_path_ptr(self) -> u64;
    fn rewrite_to_execveat(&mut self, injected_fd: u32, empty_path_ptr: u64);
    fn deny_execve(&mut self, errno: i32);
    fn restore_after_failed_execve(&mut self, original: Self);
}

#[derive(Debug, Clone, Copy)]
pub struct X86_64Registers(pub libc::user_regs_struct);

impl ExecRegisters for X86_64Registers {
    fn is_execve(self) -> bool {
        self.0.orig_rax as i64 == libc::SYS_execve
    }

    fn syscall_result(self) -> i64 {
        self.0.rax as i64
    }

    fn execve_path_ptr(self) -> u64 {
        self.0.rdi
    }

    fn rewrite_to_execveat(&mut self, injected_fd: u32, empty_path_ptr: u64) {
        let argv_ptr = self.0.rsi;
        let envp_ptr = self.0.rdx;
        self.0.orig_rax = libc::SYS_execveat as u64;
        self.0.rax = libc::SYS_execveat as u64;
        self.0.rdi = injected_fd as u64;
        self.0.rsi = empty_path_ptr;
        self.0.rdx = argv_ptr;
        self.0.r10 = envp_ptr;
        self.0.r8 = libc::AT_EMPTY_PATH as u64;
    }

    fn deny_execve(&mut self, errno: i32) {
        self.0.rax = -(errno as i64) as u64;
        self.0.orig_rax = u64::MAX;
    }

    fn restore_after_failed_execve(&mut self, original: Self) {
        let result = self.0.rax;
        *self = original;
        self.0.rax = result;
    }
}

trait PtraceOps {
    type Registers: ExecRegisters;

    fn set_options(&mut self, pid: Pid) -> nix::Result<()>;
    fn cont(&mut self, pid: Pid, sig: Option<Signal>) -> nix::Result<()>;
    fn syscall(&mut self, pid: Pid, sig: Option<Signal>) -> nix::Result<()>;
    fn get_regs(&mut self, pid: Pid) -> nix::Result<Self::Registers>;
    fn set_regs(&mut self, pid: Pid, regs: Self::Registers) -> nix::Result<()>;
    fn read_c_string(&mut self, pid: Pid, addr: u64) -> Result<Vec<u8>, PeekError>;
    fn choose_injected_fd(&mut self, pid: Pid) -> Result<u32>;
    fn get_event_message(&mut self, pid: Pid) -> nix::Result<i64>;
}

struct RealPtraceOps;

impl PtraceOps for RealPtraceOps {
    type Registers = X86_64Registers;

    fn set_options(&mut self, pid: Pid) -> nix::Result<()> {
        ptrace::setoptions(
            pid,
            Options::PTRACE_O_TRACESECCOMP
                | Options::PTRACE_O_TRACEEXEC
                | Options::PTRACE_O_TRACECLONE
                | Options::PTRACE_O_TRACEFORK
                | Options::PTRACE_O_TRACEVFORK
                | Options::PTRACE_O_EXITKILL
                | Options::PTRACE_O_TRACESYSGOOD,
        )
    }

    fn cont(&mut self, pid: Pid, sig: Option<Signal>) -> nix::Result<()> {
        ptrace::cont(pid, sig)
    }

    fn syscall(&mut self, pid: Pid, sig: Option<Signal>) -> nix::Result<()> {
        ptrace::syscall(pid, sig)
    }

    fn get_regs(&mut self, pid: Pid) -> nix::Result<Self::Registers> {
        ptrace::getregs(pid).map(X86_64Registers)
    }

    fn set_regs(&mut self, pid: Pid, regs: Self::Registers) -> nix::Result<()> {
        ptrace::setregs(pid, regs.0)
    }

    fn read_c_string(&mut self, pid: Pid, addr: u64) -> Result<Vec<u8>, PeekError> {
        copy_process_string(pid.as_raw() as u32, addr)
    }

    fn choose_injected_fd(&mut self, pid: Pid) -> Result<u32> {
        let mut used = HashSet::new();
        for entry in fs::read_dir(format!("/proc/{}/fd", pid))
            .with_context(|| format!("Failed to list fds of {pid}"))?
        {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Ok(fd) = name.parse::<u32>() else {
                continue;
            };
            used.insert(fd);
        }
        let search_start = current_fd_limit()
            .unwrap_or(1024)
            .min(i32::MAX as u32)
            .saturating_sub(1)
            .max(3);
        choose_injected_fd_from_used(&used, search_start)
    }

    fn get_event_message(&mut self, pid: Pid) -> nix::Result<i64> {
        ptrace::getevent(pid).map(|v| v as i64)
    }
}

struct ExecTracer<T: PtraceOps> {
    ops: T,
    session: ExecSession<T::Registers>,
    root_pid: Pid,
    waiting_for_exec_result: HashSet<Pid>,
}

fn current_fd_limit() -> Result<u32> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) };
    if rc != 0 {
        bail!(std::io::Error::last_os_error());
    }
    let cur = lim.rlim_cur;
    let bounded = if cur == libc::RLIM_INFINITY {
        i32::MAX as u64
    } else {
        cur
    };
    Ok(bounded.min(u32::MAX as u64) as u32)
}

fn choose_injected_fd_from_used(used: &HashSet<u32>, start: u32) -> Result<u32> {
    for fd in (3..=start).rev() {
        if !used.contains(&fd) {
            return Ok(fd);
        }
    }
    bail!("Failed to find an unused fd number for exec injection")
}

impl<T: PtraceOps> ExecTracer<T> {
    fn new(ops: T, session: ExecSession<T::Registers>, root_pid: Pid) -> Self {
        Self {
            ops,
            session,
            root_pid,
            waiting_for_exec_result: HashSet::new(),
        }
    }

    fn wait_for_initial_stop(&mut self) -> Result<()> {
        match waitpid(self.root_pid, Some(WaitPidFlag::WSTOPPED))
            .with_context(|| "Failed to wait for initial ptrace stop")?
        {
            WaitStatus::Stopped(pid, Signal::SIGSTOP) => {
                self.ops
                    .set_options(pid)
                    .with_context(|| format!("Failed to set ptrace options for {pid}"))?;
                Ok(())
            }
            status => bail!("Unexpected initial ptrace status: {status:?}"),
        }
    }

    fn resume_root(&mut self) -> Result<()> {
        self.ops
            .cont(self.root_pid, None)
            .with_context(|| format!("Failed to resume root tracee {}", self.root_pid))
    }

    fn wait_loop(&mut self) -> Result<i32> {
        loop {
            let status = waitpid(Pid::from_raw(-1), Some(WaitPidFlag::__WALL))
                .with_context(|| "Failed to wait on ptrace child")?;
            trace!("ptrace wait status: {:?}", status);
            if let Some(code) = self.handle_wait_status(status)? {
                return Ok(code);
            }
        }
    }

    fn handle_wait_status(&mut self, status: WaitStatus) -> Result<Option<i32>> {
        match status {
            WaitStatus::Exited(pid, code) => self.on_exit(pid, code),
            WaitStatus::Signaled(pid, signal, _) => self.on_signaled(pid, signal),
            WaitStatus::PtraceEvent(pid, Signal::SIGTRAP, event)
                if event == libc::PTRACE_EVENT_SECCOMP =>
            {
                self.on_execve_stop(pid)?;
                Ok(None)
            }
            WaitStatus::PtraceEvent(pid, Signal::SIGTRAP, event)
                if event == libc::PTRACE_EVENT_EXEC =>
            {
                self.on_exec_success(pid)?;
                Ok(None)
            }
            WaitStatus::PtraceEvent(pid, Signal::SIGTRAP, event)
                if event == libc::PTRACE_EVENT_CLONE
                    || event == libc::PTRACE_EVENT_FORK
                    || event == libc::PTRACE_EVENT_VFORK =>
            {
                self.on_descendant_event(pid)?;
                Ok(None)
            }
            WaitStatus::PtraceSyscall(pid) => {
                self.on_rewritten_exec_exit(pid)?;
                Ok(None)
            }
            WaitStatus::Stopped(pid, Signal::SIGSTOP)
            | WaitStatus::Stopped(pid, Signal::SIGTRAP) => {
                self.on_trace_stop(pid)?;
                Ok(None)
            }
            WaitStatus::Stopped(pid, signal) => {
                self.ops
                    .cont(pid, Some(signal))
                    .with_context(|| format!("Failed to resume signal stop for {pid}"))?;
                Ok(None)
            }
            WaitStatus::Continued(_) | WaitStatus::StillAlive => Ok(None),
            other => {
                debug!("Ignoring wait status {other:?}");
                Ok(None)
            }
        }
    }

    fn on_exit(&mut self, pid: Pid, code: i32) -> Result<Option<i32>> {
        self.cleanup_pid(pid);
        if pid == self.root_pid {
            return Ok(Some(code));
        }
        Ok(None)
    }

    fn on_signaled(&mut self, pid: Pid, signal: Signal) -> Result<Option<i32>> {
        self.cleanup_pid(pid);
        if pid == self.root_pid {
            debug!("Root tracee signaled: {:?}", signal);
            return Ok(Some(1));
        }
        Ok(None)
    }

    fn on_trace_stop(&mut self, pid: Pid) -> Result<()> {
        trace!("configuring ptrace options for pid {}", pid);
        self.ops
            .set_options(pid)
            .with_context(|| format!("Failed to set ptrace options for {pid}"))?;
        self.ops
            .cont(pid, None)
            .with_context(|| format!("Failed to resume stopped tracee {pid}"))
    }

    fn on_descendant_event(&mut self, pid: Pid) -> Result<()> {
        let descendant = self.ops.get_event_message(pid)?;
        trace!(
            "descendant ptrace event from pid {} to pid {}",
            pid, descendant
        );
        self.ops
            .cont(pid, None)
            .with_context(|| format!("Failed to resume parent tracee {pid}"))
    }

    fn deny_execve_and_resume(
        &mut self,
        pid: Pid,
        mut regs: T::Registers,
        errno: i32,
    ) -> Result<()> {
        trace!("denying execve for pid {} with errno {}", pid, errno);
        regs.deny_execve(errno);
        self.ops
            .set_regs(pid, regs)
            .with_context(|| format!("Failed to deny execve in {pid}"))?;
        self.ops
            .cont(pid, None)
            .with_context(|| format!("Failed to resume denied execve in {pid}"))
    }

    fn on_execve_stop(&mut self, pid: Pid) -> Result<()> {
        trace!("handling execve stop for pid {}", pid);
        let regs = self
            .ops
            .get_regs(pid)
            .with_context(|| format!("Failed to read registers of {pid}"))?;
        if !regs.is_execve() {
            trace!("pid {} stopped on a non-exec seccomp event", pid);
            return self
                .ops
                .cont(pid, None)
                .with_context(|| format!("Failed to resume non-exec seccomp stop {pid}"));
        }

        let path_ptr = regs.execve_path_ptr();
        let path = match self.ops.read_c_string(pid, path_ptr) {
            Ok(path) => path,
            Err(e) => return self.deny_execve_and_resume(pid, regs, errno_from_peek_error(&e)),
        };
        let empty_path_ptr = match path_ptr.checked_add(path.len() as u64) {
            Some(ptr) => ptr,
            None => return self.deny_execve_and_resume(pid, regs, libc::EFAULT),
        };
        let path = match resolve_exec_path(pid, &path) {
            Ok(path) => path,
            Err(e) => return self.deny_execve_and_resume(pid, regs, errno_from_anyhow(&e)),
        };
        let pending_plan = match build_pending_exec(&path) {
            Ok(plan) => plan,
            Err(e) => return self.deny_execve_and_resume(pid, regs, errno_from_anyhow(&e)),
        };
        let injected_fd = match self.ops.choose_injected_fd(pid) {
            Ok(fd) => fd,
            Err(e) => return self.deny_execve_and_resume(pid, regs, errno_from_anyhow(&e)),
        };
        trace!(
            "rewriting execve for pid {} path {:?} to execveat with injected fd {}",
            pid, pending_plan.policy_path, injected_fd
        );
        let mut rewritten = regs;
        rewritten.rewrite_to_execveat(injected_fd, empty_path_ptr);
        self.ops
            .set_regs(pid, rewritten)
            .with_context(|| format!("Failed to rewrite execve for {pid}"))?;

        self.session.insert_pending(
            pid,
            PendingExec {
                policy_path: pending_plan.policy_path,
                injected_fd,
                original_regs: regs,
                inject: pending_plan.inject,
                inherited_fd_path: pending_plan.inherited_fd_path,
            },
        );
        self.waiting_for_exec_result.insert(pid);
        self.ops
            .syscall(pid, None)
            .with_context(|| format!("Failed to wait for rewritten exec result in {pid}"))
    }

    fn on_exec_success(&mut self, pid: Pid) -> Result<()> {
        trace!("exec succeeded for pid {}", pid);
        if let Some(pending) = self.session.take_pending(pid) {
            if let Some(path) = pending.inherited_fd_path {
                self.session
                    .record_inherited_exec_fd(pid, pending.injected_fd, path);
            }
        }
        self.waiting_for_exec_result.remove(&pid);
        self.ops
            .cont(pid, None)
            .with_context(|| format!("Failed to resume after exec for {pid}"))
    }

    fn on_rewritten_exec_exit(&mut self, pid: Pid) -> Result<()> {
        if !self.waiting_for_exec_result.remove(&pid) {
            debug!("unexpected syscall-exit stop for pid {}", pid);
            return self
                .ops
                .cont(pid, None)
                .with_context(|| format!("Failed to resume unexpected syscall stop for {pid}"));
        }

        let regs = self
            .ops
            .get_regs(pid)
            .with_context(|| format!("Failed to read rewritten exec exit registers of {pid}"))?;
        if let Some(pending) = self.session.take_pending(pid) {
            if regs.syscall_result() < 0 {
                debug!(
                    "rewritten execveat failed for pid {} path {:?} errno {}",
                    pid,
                    pending.policy_path,
                    regs.syscall_result()
                );
                let mut restored = regs;
                restored.restore_after_failed_execve(pending.original_regs);
                self.ops.set_regs(pid, restored).with_context(|| {
                    format!("Failed to restore failed execve registers for {pid}")
                })?;
            } else {
                debug!(
                    "rewritten execveat returned {} for pid {}",
                    regs.syscall_result(),
                    pid
                );
            }
        }
        self.ops
            .cont(pid, None)
            .with_context(|| format!("Failed to resume tracee after exec exit for {pid}"))
    }

    fn cleanup_pid(&mut self, pid: Pid) {
        self.waiting_for_exec_result.remove(&pid);
        self.session.clear_pid(pid);
    }
}

struct PendingExecPlan {
    policy_path: PathBuf,
    inject: PendingExecInject,
    inherited_fd_path: Option<PathBuf>,
}

fn build_pending_exec(path: &Path) -> Result<PendingExecPlan> {
    if parse_shebang(&read_binprm_prefix(path)?).is_some() {
        Ok(PendingExecPlan {
            policy_path: path.to_path_buf(),
            inject: PendingExecInject::Trampoline {
                original_script: path.to_path_buf(),
            },
            inherited_fd_path: None,
        })
    } else {
        Ok(PendingExecPlan {
            policy_path: path.to_path_buf(),
            inject: PendingExecInject::Path(path.to_path_buf()),
            inherited_fd_path: Some(path.to_path_buf()),
        })
    }
}

fn resolve_exec_path(pid: Pid, raw_path: &[u8]) -> Result<PathBuf> {
    let raw_path = Path::new(std::ffi::OsStr::from_bytes(raw_path));
    if raw_path.is_absolute() {
        return Ok(raw_path.to_path_buf());
    }
    Ok(fs::read_link(format!("/proc/{}/cwd", pid))
        .with_context(|| format!("Failed to resolve cwd of {pid}"))?
        .join(raw_path))
}

fn resolve_exec_path_from_cwd(raw_path: &Path) -> Result<PathBuf> {
    if raw_path.is_absolute() {
        return Ok(raw_path.to_path_buf());
    }
    Ok(std::env::current_dir()
        .with_context(|| "Failed to resolve current working directory")?
        .join(raw_path))
}

fn read_binprm_prefix(path: &Path) -> Result<Vec<u8>> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("Failed to open {:?} for shebang probing", path))?;
    let mut bytes = vec![0; BINPRM_BUF_SIZE];
    let nread = file
        .read(&mut bytes)
        .with_context(|| format!("Failed to read {:?} for shebang probing", path))?;
    bytes.truncate(nread);
    Ok(bytes)
}

fn parse_shebang(buf: &[u8]) -> Option<Shebang> {
    if !buf.starts_with(b"#!") {
        return None;
    }

    let newline = buf.iter().position(|b| *b == b'\n').unwrap_or(buf.len());
    let line = &buf[2..newline];
    let line = trim_ascii_leading_space_tabs(line);
    if line.is_empty() {
        return None;
    }

    let interpreter_end = line
        .iter()
        .position(|b| *b == b' ' || *b == b'\t')
        .unwrap_or(line.len());
    let interpreter = PathBuf::from(std::ffi::OsString::from_vec(
        line[..interpreter_end].to_vec(),
    ));
    if interpreter.as_os_str().is_empty() {
        return None;
    }

    let rest = trim_ascii_leading_space_tabs(&line[interpreter_end..]);
    let arg = if rest.is_empty() {
        None
    } else {
        Some(std::ffi::OsString::from_vec(trim_trailing_cr(rest).to_vec()))
    };

    Some(Shebang { interpreter, arg })
}

fn trim_ascii_leading_space_tabs(mut bytes: &[u8]) -> &[u8] {
    while matches!(bytes.first(), Some(b' ' | b'\t')) {
        bytes = &bytes[1..];
    }
    bytes
}

fn trim_trailing_cr(mut bytes: &[u8]) -> &[u8] {
    while matches!(bytes.last(), Some(b'\r')) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

fn create_trampoline_memfd(cage_box_path: &Path, original_script: &Path) -> Result<OwnedFd> {
    let interpreter = cage_box_path.as_os_str().as_bytes();
    if interpreter
        .iter()
        .any(|b| matches!(*b, b' ' | b'\t' | b'\n' | b'\r'))
    {
        bail!(
            "Cage Box executable path {:?} cannot be used in a shebang line",
            cage_box_path
        );
    }
    if original_script
        .as_os_str()
        .as_bytes()
        .iter()
        .any(|b| matches!(*b, b'\n' | b'\r'))
    {
        bail!("Original script path {:?} contains a newline", original_script);
    }

    let mut payload = Vec::new();
    payload.extend_from_slice(b"#!");
    payload.extend_from_slice(interpreter);
    payload.extend_from_slice(b" shebang\n");
    payload.extend_from_slice(original_script.as_os_str().as_bytes());
    payload.extend_from_slice(b"\n");

    let name = CString::new("cage-box-shebang").expect("static memfd name must be valid");
    let memfd = memfd_create(name.as_c_str(), MemFdCreateFlag::MFD_ALLOW_SEALING)
        .with_context(|| "Failed to create memfd for shebang trampoline")?;
    let mut memfd_file = std::fs::File::from(memfd);
    std::io::Write::write_all(&mut memfd_file, &payload)
        .with_context(|| "Failed to write shebang trampoline payload")?;
    memfd_file
        .seek(SeekFrom::Start(0))
        .with_context(|| "Failed to rewind trampoline memfd")?;
    fchmod(memfd_file.as_raw_fd(), Mode::from_bits_truncate(0o700))
        .with_context(|| "Failed to make trampoline memfd executable")?;
    Ok(memfd_file.into())
}

fn read_trampoline_original_script(trampoline_path: &Path) -> Result<PathBuf> {
    let payload = if let Some(fd) =
        parse_script_fd_alias(std::process::id(), trampoline_path)
    {
        let duplicated = unsafe { libc::dup(fd as i32) };
        if duplicated < 0 {
            bail!(std::io::Error::last_os_error());
        }
        let duplicated = unsafe { OwnedFd::from_raw_fd(duplicated) };
        let mut file = std::fs::File::from(duplicated);
        let mut payload = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut payload)
            .with_context(|| format!("Failed to read shebang trampoline fd {}", fd))?;
        payload
    } else {
        fs::read(trampoline_path)
            .with_context(|| format!("Failed to read shebang trampoline {:?}", trampoline_path))?
    };
    let mut lines = payload.splitn(3, |b| *b == b'\n');
    let _ = lines
        .next()
        .with_context(|| "Shebang trampoline is missing the interpreter line")?;
    let original = lines
        .next()
        .with_context(|| "Shebang trampoline is missing the original script path")?;
    if original.is_empty() {
        bail!("Shebang trampoline did not contain an original script path");
    }
    Ok(PathBuf::from(std::ffi::OsString::from_vec(original.to_vec())))
}

fn build_shebang_exec(
    original_script: &Path,
    argv_tail: &[OsString],
) -> Result<(PathBuf, Vec<OsString>)> {
    let mut current_exec = original_script.to_path_buf();
    let mut argv = vec![original_script.as_os_str().to_os_string()];
    argv.extend(argv_tail.iter().cloned());

    for _ in 0..BINPRM_MAX_RECURSION {
        let Some(shebang) = parse_shebang(&read_binprm_prefix(&current_exec)?) else {
            return Ok((current_exec, argv));
        };
        let interpreter = resolve_exec_path_from_cwd(&shebang.interpreter)?;
        let mut next_argv = vec![interpreter.as_os_str().to_os_string()];
        if let Some(arg) = shebang.arg {
            next_argv.push(arg);
        }
        next_argv.extend(argv);
        argv = next_argv;
        current_exec = interpreter;
    }

    if parse_shebang(&read_binprm_prefix(&current_exec)?).is_some() {
        bail!(std::io::Error::from_raw_os_error(libc::ELOOP));
    }
    Ok((current_exec, argv))
}

pub fn run_shebang_trampoline(args: &[OsString]) -> Result<()> {
    let trampoline_path = args
        .first()
        .map(PathBuf::from)
        .with_context(|| "Missing trampoline script path")?;
    let original_script = read_trampoline_original_script(&trampoline_path)?;
    let (exec_path, argv) = build_shebang_exec(&original_script, &args[1..])?;

    let error = Command::new(&exec_path)
        .arg0(&argv[0])
        .args(&argv[1..])
        .exec();
    Err(anyhow!(
        "Failed to execute resolved shebang interpreter {:?}: {:?}",
        exec_path,
        error
    ))
}

fn copy_exec_target_to_memfd(path: &Path) -> Result<OwnedFd> {
    let source = nix::fcntl::open(path, OFlag::O_RDONLY | OFlag::O_CLOEXEC, Mode::empty())
        .with_context(|| format!("Failed to open exec target {:?}", path))?;
    // SAFETY: open returned a fresh owned fd.
    let source = unsafe { OwnedFd::from_raw_fd(source) };

    let name = CString::new(
        path.file_name()
            .unwrap_or_else(|| std::ffi::OsStr::new("cage-box"))
            .as_bytes(),
    )
    .expect("static memfd name must be valid");
    let memfd = memfd_create(name.as_c_str(), MemFdCreateFlag::MFD_ALLOW_SEALING)
        .with_context(|| "Failed to create memfd for exec target")?;

    let mut source_file = std::fs::File::from(source);
    let mut memfd_file = std::fs::File::from(memfd);
    std::io::copy(&mut source_file, &mut memfd_file)
        .with_context(|| format!("Failed to copy exec target {:?} into memfd", path))?;
    memfd_file
        .seek(SeekFrom::Start(0))
        .with_context(|| "Failed to rewind exec memfd")?;
    fchmod(memfd_file.as_raw_fd(), Mode::from_bits_truncate(0o700))
        .with_context(|| "Failed to make exec memfd executable")?;

    Ok(memfd_file.into())
}

fn parse_script_fd_alias(pid: u32, requested_path: &Path) -> Option<u32> {
    let mut components = requested_path.components();
    match (
        components.next(),
        components.next(),
        components.next(),
        components.next(),
        components.next(),
    ) {
        (
            Some(std::path::Component::RootDir),
            Some(std::path::Component::Normal(dev)),
            Some(std::path::Component::Normal(fd_dir)),
            Some(std::path::Component::Normal(fd)),
            None,
        ) if dev == "dev" && fd_dir == "fd" => fd.to_str()?.parse().ok(),
        (
            Some(std::path::Component::RootDir),
            Some(std::path::Component::Normal(proc_)),
            Some(std::path::Component::Normal(self_)),
            Some(std::path::Component::Normal(fd_dir)),
            Some(std::path::Component::Normal(fd)),
        ) if proc_ == "proc" && self_ == "self" && fd_dir == "fd" => {
            if components.next().is_none() {
                fd.to_str()?.parse().ok()
            } else {
                None
            }
        }
        (
            Some(std::path::Component::RootDir),
            Some(std::path::Component::Normal(proc_)),
            Some(std::path::Component::Normal(pid_component)),
            Some(std::path::Component::Normal(fd_dir)),
            Some(std::path::Component::Normal(fd)),
        ) if proc_ == "proc" && fd_dir == "fd" => {
            let path_pid: u32 = pid_component.to_str()?.parse().ok()?;
            if path_pid != pid {
                return None;
            }
            if components.next().is_none() {
                fd.to_str()?.parse().ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

fn errno_from_peek_error(error: &PeekError) -> i32 {
    match error {
        PeekError::SyscallError(errno) => *errno as i32,
        PeekError::ProcessMemoryDenied(_) => libc::EPERM,
        PeekError::Unexpected(err) => errno_from_anyhow(err),
    }
}

fn errno_from_anyhow(error: &anyhow::Error) -> i32 {
    if let Some(errno) = error.downcast_ref::<nix::Error>() {
        return *errno as i32;
    }
    if let Some(io_error) = error.downcast_ref::<std::io::Error>() {
        return io_error.raw_os_error().unwrap_or(libc::EINVAL);
    }
    libc::EINVAL
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::errno::Errno;
    use tempfile::tempdir;

    #[derive(Default)]
    struct MockPtraceOps {
        regs: HashMap<Pid, X86_64Registers>,
        strings: HashMap<(Pid, u64), Vec<u8>>,
        injected_fds: HashMap<Pid, u32>,
        events: HashMap<Pid, i64>,
        options_set: Vec<Pid>,
        continued: Vec<(Pid, Option<Signal>)>,
        syscall_waits: Vec<(Pid, Option<Signal>)>,
    }

    impl MockPtraceOps {
        fn with_regs(mut self, pid: Pid, regs: X86_64Registers) -> Self {
            self.regs.insert(pid, regs);
            self
        }
    }

    impl PtraceOps for MockPtraceOps {
        type Registers = X86_64Registers;

        fn set_options(&mut self, pid: Pid) -> nix::Result<()> {
            self.options_set.push(pid);
            Ok(())
        }

        fn cont(&mut self, pid: Pid, sig: Option<Signal>) -> nix::Result<()> {
            self.continued.push((pid, sig));
            Ok(())
        }

        fn syscall(&mut self, pid: Pid, sig: Option<Signal>) -> nix::Result<()> {
            self.syscall_waits.push((pid, sig));
            Ok(())
        }

        fn get_regs(&mut self, pid: Pid) -> nix::Result<Self::Registers> {
            Ok(*self.regs.get(&pid).expect("missing regs"))
        }

        fn set_regs(&mut self, pid: Pid, regs: Self::Registers) -> nix::Result<()> {
            self.regs.insert(pid, regs);
            Ok(())
        }

        fn read_c_string(&mut self, pid: Pid, addr: u64) -> Result<Vec<u8>, PeekError> {
            self.strings
                .get(&(pid, addr))
                .cloned()
                .ok_or(PeekError::SyscallError(Errno::EFAULT))
        }

        fn choose_injected_fd(&mut self, pid: Pid) -> Result<u32> {
            Ok(*self.injected_fds.get(&pid).unwrap_or(&17))
        }

        fn get_event_message(&mut self, pid: Pid) -> nix::Result<i64> {
            Ok(*self.events.get(&pid).expect("missing event message"))
        }
    }

    fn execve_regs(path_ptr: u64, argv: u64, envp: u64) -> X86_64Registers {
        let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
        regs.orig_rax = libc::SYS_execve as u64;
        regs.rdi = path_ptr;
        regs.rsi = argv;
        regs.rdx = envp;
        X86_64Registers(regs)
    }

    #[test]
    fn rewrites_execve_to_execveat_and_records_pending_state() {
        let pid = Pid::from_raw(100);
        let mut ops = MockPtraceOps::default().with_regs(pid, execve_regs(0x1000, 0x2000, 0x3000));
        ops.strings.insert((pid, 0x1000), b"/bin/echo".to_vec());
        ops.injected_fds.insert(pid, 42);

        let session = ExecSession::new();
        let mut tracer = ExecTracer::new(ops, session.clone(), pid);
        tracer.on_execve_stop(pid).unwrap();

        let regs = tracer.ops.regs[&pid].0;
        assert_eq!(regs.orig_rax as i64, libc::SYS_execveat);
        assert_eq!(regs.rax as i64, libc::SYS_execveat);
        assert_eq!(regs.rdi, 42);
        assert_eq!(regs.rsi, 0x1000 + b"/bin/echo".len() as u64);
        assert_eq!(regs.rdx, 0x2000);
        assert_eq!(regs.r10, 0x3000);
        assert_eq!(regs.r8, libc::AT_EMPTY_PATH as u64);
        assert_eq!(tracer.ops.syscall_waits, vec![(pid, None)]);

        let pending = session.take_pending(pid).expect("pending exec");
        assert_eq!(pending.policy_path, PathBuf::from("/bin/echo"));
        assert_eq!(pending.injected_fd, 42);
        assert!(matches!(pending.inject, PendingExecInject::Path(ref path) if path == Path::new("/bin/echo")));
    }

    #[test]
    fn relative_exec_uses_original_path_end_for_empty_path_pointer() {
        let dir = tempdir().unwrap();
        let command = dir.path().join("relative-command");
        fs::write(&command, b"\x7fELF").unwrap();
        let old_cwd = std::env::current_dir().unwrap();
        std::env::set_current_dir(dir.path()).unwrap();

        let pid = Pid::from_raw(std::process::id() as i32);
        let mut ops = MockPtraceOps::default().with_regs(pid, execve_regs(0x1000, 0x2000, 0x3000));
        ops.strings
            .insert((pid, 0x1000), b"relative-command".to_vec());

        let session = ExecSession::new();
        let mut tracer = ExecTracer::new(ops, session.clone(), pid);
        tracer.on_execve_stop(pid).unwrap();
        std::env::set_current_dir(old_cwd).unwrap();

        let regs = tracer.ops.regs[&pid].0;
        assert_eq!(regs.orig_rax as i64, libc::SYS_execveat);
        assert_eq!(regs.rsi, 0x1000 + b"relative-command".len() as u64);

        let pending = session.take_pending(pid).expect("pending exec");
        assert!(pending.policy_path.is_absolute());
        assert!(pending.policy_path.ends_with("relative-command"));
    }

    #[test]
    fn restores_original_registers_after_failed_execveat() {
        let pid = Pid::from_raw(101);
        let original = execve_regs(0x1000, 0x2000, 0x3000);
        let mut rewritten = original;
        rewritten.rewrite_to_execveat(11, 0x1009);
        rewritten.0.rax = -(libc::ENOENT as i64) as u64;

        let session = ExecSession::new();
        session.insert_pending(
            pid,
            PendingExec {
                policy_path: PathBuf::from("/bin/missing"),
                injected_fd: 11,
                original_regs: original,
                inject: PendingExecInject::Path(PathBuf::from("/bin/missing")),
                inherited_fd_path: Some(PathBuf::from("/bin/missing")),
            },
        );
        let mut tracer = ExecTracer::new(
            MockPtraceOps::default().with_regs(pid, rewritten),
            session,
            pid,
        );
        tracer.waiting_for_exec_result.insert(pid);

        tracer.on_rewritten_exec_exit(pid).unwrap();

        let regs = tracer.ops.regs[&pid].0;
        assert_eq!(regs.orig_rax as i64, libc::SYS_execve);
        assert_eq!(regs.rdi, 0x1000);
        assert_eq!(regs.rsi, 0x2000);
        assert_eq!(regs.rdx, 0x3000);
        assert_eq!(regs.rax as i64, -(libc::ENOENT as i64));
        assert_eq!(tracer.ops.continued, vec![(pid, None)]);
    }

    #[test]
    fn missing_exec_returns_enoent_to_tracee() {
        let pid = Pid::from_raw(106);
        let original = execve_regs(0x4000, 0x5000, 0x6000);
        let mut rewritten = original;
        rewritten.rewrite_to_execveat(13, 0x400c);
        rewritten.0.rax = -(libc::ENOENT as i64) as u64;

        let session = ExecSession::new();
        session.insert_pending(
            pid,
            PendingExec {
                policy_path: PathBuf::from("/tmp/does-not-exist"),
                injected_fd: 13,
                original_regs: original,
                inject: PendingExecInject::Path(PathBuf::from("/tmp/does-not-exist")),
                inherited_fd_path: Some(PathBuf::from("/tmp/does-not-exist")),
            },
        );
        let mut tracer = ExecTracer::new(
            MockPtraceOps::default().with_regs(pid, rewritten),
            session,
            pid,
        );
        tracer.waiting_for_exec_result.insert(pid);

        tracer.on_rewritten_exec_exit(pid).unwrap();

        let regs = tracer.ops.regs[&pid].0;
        assert_eq!(regs.orig_rax as i64, libc::SYS_execve);
        assert_eq!(regs.rax as i64, -(libc::ENOENT as i64));
    }

    #[test]
    fn resolve_exec_path_failure_returns_enoent_to_tracee() {
        let pid = Pid::from_raw(999_999);
        let mut ops = MockPtraceOps::default().with_regs(pid, execve_regs(0x7000, 0x8000, 0x9000));
        ops.strings
            .insert((pid, 0x7000), b"relative-command".to_vec());

        let session = ExecSession::new();
        let mut tracer = ExecTracer::new(ops, session.clone(), pid);
        tracer.on_execve_stop(pid).unwrap();

        let regs = tracer.ops.regs[&pid].0;
        assert_eq!(regs.orig_rax, u64::MAX);
        assert_eq!(regs.rax as i64, -(libc::ENOENT as i64));
        assert!(session.take_pending(pid).is_none());
        assert_eq!(tracer.ops.continued, vec![(pid, None)]);
    }

    #[test]
    fn choose_injected_fd_prefers_high_end_of_fd_space() {
        let used = HashSet::from([3_u32, 4, 5, 42, 1000]);
        let chosen = choose_injected_fd_from_used(&used, 4096).unwrap();
        assert_eq!(chosen, 4096);
    }

    #[test]
    fn choose_injected_fd_skips_used_high_end_entries() {
        let used = HashSet::from([4096_u32, 4095, 100, 3]);
        let chosen = choose_injected_fd_from_used(&used, 4096).unwrap();
        assert_eq!(chosen, 4094);
    }

    #[test]
    fn cleanup_happens_on_exec_event_and_process_exit() {
        let pid = Pid::from_raw(103);
        let session = ExecSession::new();
        session.insert_pending(
            pid,
            PendingExec {
                policy_path: PathBuf::from("/bin/true"),
                injected_fd: 7,
                original_regs: execve_regs(0x1000, 0x2000, 0x3000),
                inject: PendingExecInject::Path(PathBuf::from("/bin/true")),
                inherited_fd_path: Some(PathBuf::from("/bin/true")),
            },
        );
        let mut tracer = ExecTracer::new(MockPtraceOps::default(), session.clone(), pid);
        tracer.waiting_for_exec_result.insert(pid);

        tracer.on_exec_success(pid).unwrap();
        assert!(session.take_pending(pid).is_none());
        assert!(!tracer.waiting_for_exec_result.contains(&pid));

        assert_eq!(tracer.on_exit(pid, 0).unwrap(), Some(0));
    }

    #[test]
    fn exec_success_keeps_script_fd_mapping_for_reopen() {
        let pid = Pid::from_raw(106);
        let session = ExecSession::new();
        session.insert_pending(
            pid,
            PendingExec {
                policy_path: PathBuf::from("/tmp/script.sh"),
                injected_fd: 5,
                original_regs: execve_regs(0x1000, 0x2000, 0x3000),
                inject: PendingExecInject::Path(PathBuf::from("/tmp/script.sh")),
                inherited_fd_path: Some(PathBuf::from("/tmp/script.sh")),
            },
        );
        let mut tracer = ExecTracer::new(MockPtraceOps::default(), session.clone(), pid);
        tracer.waiting_for_exec_result.insert(pid);

        tracer.on_exec_success(pid).unwrap();

        assert_eq!(
            session.resolve_script_fd_path(pid.as_raw() as u32, Path::new("/dev/fd/5")),
            Some(PathBuf::from("/tmp/script.sh"))
        );
        assert_eq!(
            session.resolve_script_fd_path(pid.as_raw() as u32, Path::new("/proc/self/fd/5")),
            Some(PathBuf::from("/tmp/script.sh"))
        );
    }

    #[test]
    fn descendant_events_resume_parent_and_new_child_stops_get_configured() {
        let parent = Pid::from_raw(104);
        let child = Pid::from_raw(105);
        let mut ops = MockPtraceOps::default();
        ops.events.insert(parent, child.as_raw() as i64);
        let mut tracer = ExecTracer::new(ops, ExecSession::new(), parent);

        tracer.on_descendant_event(parent).unwrap();
        tracer.on_trace_stop(child).unwrap();

        assert_eq!(tracer.ops.continued, vec![(parent, None), (child, None)]);
        assert_eq!(tracer.ops.options_set, vec![child]);
    }

    #[test]
    fn shebang_exec_uses_trampoline_payload() {
        let dir = tempdir().unwrap();
        let script = dir.path().join("script.sh");
        fs::write(&script, b"#!/usr/bin/env bash\nexit 0\n").unwrap();

        let plan = build_pending_exec(&script).unwrap();
        assert_eq!(plan.policy_path, script);
        assert!(matches!(
            plan.inject,
            PendingExecInject::Trampoline { ref original_script } if original_script == &script
        ));
        assert!(plan.inherited_fd_path.is_none());
    }

    #[test]
    fn build_shebang_exec_preserves_original_script_path_in_argv() {
        let dir = tempdir().unwrap();
        let script = dir.path().join("script.sh");
        fs::write(&script, b"#!/usr/bin/env bash\nexit 0\n").unwrap();

        let (exec_path, argv) =
            build_shebang_exec(&script, &[OsString::from("arg1"), OsString::from("arg2")]).unwrap();

        assert_eq!(exec_path, PathBuf::from("/usr/bin/env"));
        assert_eq!(argv[0], OsString::from("/usr/bin/env"));
        assert_eq!(argv[1], OsString::from("bash"));
        assert_eq!(argv[2], script.as_os_str());
        assert_eq!(argv[3], OsString::from("arg1"));
        assert_eq!(argv[4], OsString::from("arg2"));
    }

    #[test]
    fn parse_shebang_keeps_full_optional_argument() {
        let shebang =
            parse_shebang(b"#!/usr/bin/env -S bash -eu\n").expect("expected shebang parse");
        assert_eq!(shebang.interpreter, PathBuf::from("/usr/bin/env"));
        assert_eq!(shebang.arg, Some(OsString::from("-S bash -eu")));
    }
}

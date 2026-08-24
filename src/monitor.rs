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
use anyhow::{Context, Result};
use bytemuck::NoUninit;
use libc::{c_int, c_long};
use libseccomp::{ScmpAction, ScmpNotifReq, ScmpNotifResp, error::SeccompErrno};
use libseccomp::{ScmpNotifRespFlags, notify_id_valid};
use log::{debug, error, trace, warn};
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, open, readlinkat};
use nix::sys::stat::{FchmodatFlags, Mode, fstat, makedev};
use nix::unistd::{AccessFlags, Gid, Uid, faccessat, fchownat, truncate};
use nix::{NixPath, unistd};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::ptrace_exec::{
    ExecRewriteState, executable_memfd_from_bytes, open_executable_for_target,
};
use crate::rules::{FdBackedPath, FdBackedPathFlags, Permissions};
use crate::seccomp::{
    self, PeekError, ProcessMemory, copy_process_bytes, copy_process_path, copy_process_string,
    copy_process_struct, get_process_credentials, get_process_cwd, get_process_fd_path,
    monitor_seccomp_notifications,
};
use crate::shebang::{self, BINPRM_BUF_SIZE, BINPRM_MAX_RECURSION, Shebang};
use crate::sys_util::EffectiveUidGid;

/// Enumeration of syscalls we should monitor, which are not covered by
/// Landlock. This list is not exhaustive yet.
static DEFAULT_SYSCALLS_TO_MONITOR: &[i32] = &[
    libc::SYS_access as i32,
    libc::SYS_chmod as i32,
    libc::SYS_fchmodat as i32,
    libc::SYS_fchmodat2 as i32,
    libc::SYS_chown as i32,
    libc::SYS_lchown as i32,
    libc::SYS_fchownat as i32,
    libc::SYS_faccessat as i32,
    libc::SYS_faccessat2 as i32,
    libc::SYS_truncate as i32,
    libc::SYS_stat as i32,
    libc::SYS_newfstatat as i32,
    libc::SYS_setxattr as i32,
    libc::SYS_lsetxattr as i32,
    libc::SYS_utime as i32,
    libc::SYS_utimes as i32,
    libc::SYS_futimesat as i32,
    libc::SYS_utimensat as i32,
];

/// Extra syscalls that Lnadlock covers but Cage Box monitors in the interactive
/// mode to detect file path access. An opt-in CLI parameter also enables
/// monitoring of these syscalls.
static EXTRA_SYSCALLS_TO_MONITOR: &[i32] = &[
    libc::SYS_unlink as i32,
    libc::SYS_unlinkat as i32,
    libc::SYS_link as i32,
    libc::SYS_linkat as i32,
    libc::SYS_symlink as i32,
    libc::SYS_symlinkat as i32,
    libc::SYS_open as i32,
    libc::SYS_openat as i32,
    libc::SYS_openat2 as i32,
    libc::SYS_mkdir as i32,
    libc::SYS_mkdirat as i32,
    libc::SYS_rmdir as i32,
    libc::SYS_mknod as i32,
    libc::SYS_mknodat as i32,
    libc::SYS_rename as i32,
    libc::SYS_renameat as i32,
    libc::SYS_readlink as i32,
    libc::SYS_readlinkat as i32,
];

/// Maximum extended attribute size from /usr/include/linux/limits.h
const XATTR_SIZE_LIMIT: usize = 65536;

pub trait Policy: Send + Sync {
    fn allows_path(&self, path: &FdBackedPath, perms: Permissions) -> bool;

    fn get_allowed_perms(&self, path: &FdBackedPath) -> Permissions;

    fn left_allows_right_permissions(&self, base: &FdBackedPath, comparer: &FdBackedPath) -> bool {
        let perm_base = self.get_allowed_perms(base);
        let perm_comparer = self.get_allowed_perms(comparer);
        perm_base.contains(perm_comparer)
    }
}

/// Sets up the seccomp notification filter and returns the notification file
/// descriptor of the installed filter. When `monitor_all_syscalls` is true,
/// opt-in syscalls handled in interactive mode are also monitored.
pub fn setup_seccomp_filter(monitor_all_syscalls: bool, trace_exec: bool) -> Result<RawFd> {
    let mut syscalls: Vec<(i32, ScmpAction)> = DEFAULT_SYSCALLS_TO_MONITOR
        .iter()
        .map(|nr| (*nr, ScmpAction::Notify))
        .collect();
    if monitor_all_syscalls {
        syscalls.extend(
            EXTRA_SYSCALLS_TO_MONITOR
                .iter()
                .copied()
                .map(|nr| (nr, ScmpAction::Notify)),
        );
    }
    if trace_exec {
        syscalls.push((libc::SYS_execve as i32, ScmpAction::Trace(0)));
        syscalls.push((libc::SYS_execveat as i32, ScmpAction::Notify));
    }

    let notif_fd = seccomp::setup_seccomp_filter_with_actions(syscalls.into_iter())
        .with_context(|| format!("Failed to setup seccomp filter"))?;

    Ok(notif_fd)
}

/// Starts a background thread to monitor and hadle seccomp notifications.
pub fn start_monitoring(
    notif_fd: OwnedFd,
    policy: impl Policy + 'static,
    exec_state: Option<ExecRewriteState>,
    target_tty: Option<OwnedFd>,
) {
    let _ = std::thread::spawn(move || {
        if is_self_ugid_switchable().expect("Failed to test uid/gid switchability") {
            debug!("The monitor thread can switch its effective uid/gid");
            start_monitoring_inner::<EffectiveUidGid>(notif_fd, policy, exec_state, target_tty);
        } else {
            debug!("The monitor thread cannot switch its effective uid/gid");
            start_monitoring_inner::<UgidNoOp>(notif_fd, policy, exec_state, target_tty);
        }
    });
}

fn start_monitoring_inner<U: UidGidRAII>(
    notif_fd: OwnedFd,
    policy: impl Policy,
    exec_state: Option<ExecRewriteState>,
    target_tty: Option<OwnedFd>,
) {
    let memory_warning_shown = Mutex::new(HashSet::<u32>::new());
    monitor_seccomp_notifications(notif_fd.as_fd(), |req| {
        let is_pending_exec = exec_state.as_ref().is_some_and(|state| {
            state
                .with_pending(req.pid, |_| ())
                .is_some()
        });
        let tgid = match seccomp::get_process_tgid(req.pid) {
            Ok(tgid) => tgid,
            // A rewritten exec notification is keyed by TID and does not use
            // the TGID for FD injection. Handle it so `mark_notified` drives
            // the ptrace failure path even if procfs races with thread exit.
            Err(_) if is_pending_exec => req.pid,
            Err(e) if exec_state.is_some() => {
                debug!("Cannot resolve thread group for seccomp notification: {e:?}");
                let resp = ScmpNotifResp::new_error(
                    req.id,
                    -libc::EBUSY,
                    ScmpNotifRespFlags::empty(),
                );
                let _ = resp.respond(notif_fd.as_raw_fd());
                return;
            }
            Err(_) => req.pid,
        };
        let req = ScmpNotifReqContext {
            req,
            notif_fd: notif_fd.as_fd(),
            tgid,
        };
        trace!("Received seccomp notification: {:?}", req);

        let syscall_result = handle_path_syscall_with_exec::<_, U>(
            &req,
            &policy,
            exec_state.as_ref(),
            target_tty.as_ref().map(AsFd::as_fd),
        );

        // If the emulated system call needs to return a FD, inject the result FD and send it to the target atomically.
        if let Ok(NotifiedSyscallResult::Fd(fd)) = &syscall_result {
            let inject = || {
                seccomp::addfd_and_respond(req.notif_fd, req.req.id, fd.as_fd(), 0)
            };
            let result = match exec_state.as_ref() {
                Some(exec_state) => exec_state.try_inject_ordinary_fd(req.tgid, inject),
                None => Some(inject()),
            };
            let Some(result) = result else {
                let resp = ScmpNotifResp::new_error(
                    req.req.id,
                    -libc::EBUSY,
                    ScmpNotifRespFlags::empty(),
                );
                let _ = resp.respond(notif_fd.as_raw_fd());
                return;
            };
            if let Err(e) = result {
                warn!("A file could not be sent to the target process. {e:#?}");
                // Send EINVAL in case the target is blocked. This would result
                // in EINPROGRESS if the target syscall is not blocked, which can be ignored.
                let resp = ScmpNotifResp::new_error(
                    req.req.id,
                    -(libc::EINVAL),
                    ScmpNotifRespFlags::empty(),
                );
                let _ = resp.respond(notif_fd.as_raw_fd());
            };
            return;
        }
        if let Ok(NotifiedSyscallResult::FixedFdAndContinue {
            fd,
            target_fd,
            flags,
        }) = &syscall_result
        {
            if let Err(e) =
                seccomp::addfd_to_target(
                    req.notif_fd,
                    req.req.id,
                    fd.as_fd(),
                    *target_fd as RawFd,
                    *flags,
                )
            {
                warn!("A file could not be injected into fd {target_fd}: {e:#?}");
                let resp = ScmpNotifResp::new_error(
                    req.req.id,
                    -(libc::EINVAL),
                    ScmpNotifRespFlags::empty(),
                );
                let _ = resp.respond(notif_fd.as_raw_fd());
                return;
            }
            if let Err(e) = seccomp::continue_notified_syscall(req.notif_fd, req.req.id) {
                warn!("Failed to continue execveat after FD injection: {e:#?}");
            }
            return;
        }

        // Return the result if the result action is not FD injection.
        let resp = match syscall_result {
            Ok(NotifiedSyscallResult::Fd(_)) => unreachable!(),
            Ok(NotifiedSyscallResult::FixedFdAndContinue { .. }) => unreachable!(),
            Ok(NotifiedSyscallResult::Continue) => {
                ScmpNotifResp::new_continue(req.req.id, ScmpNotifRespFlags::empty())
            }
            Ok(NotifiedSyscallResult::Int(ret)) => {
                ScmpNotifResp::new_val(req.req.id, ret, ScmpNotifRespFlags::empty())
            }
            Err(SyscallError::Errno(errno)) => {
                ScmpNotifResp::new_error(req.req.id, -(errno as i32), ScmpNotifRespFlags::empty())
            }
            Err(SyscallError::ProcessMemoryDenied(pid)) => {
                let mut memory_warning_shown = memory_warning_shown
                    .lock()
                    .expect("Failed to acquire a mutex for memory_warning_shown");
                if !memory_warning_shown.contains(&pid) {
                    warn!("Cannot access memory of {pid}. Some system calls Landlock does not cover would be unconditionally denied. (e.g. chmod, chown, fstat). Possibly because the process called prctl(PR_SET_DUMPABLE, 0).");
                    memory_warning_shown.insert(pid);
                }
                ScmpNotifResp::new_error(
                    req.req.id,
                    -(Errno::EPERM as i32),
                    ScmpNotifRespFlags::empty(),
                )
            }
            Err(SyscallError::Unexpected(e)) => {
                error!("[BUG][monitor] Failed to handle syscall: {:#?}", e);
                ScmpNotifResp::new_error(
                    req.req.id,
                    -(Errno::EINVAL as i32),
                    ScmpNotifRespFlags::empty(),
                )
            }
        };
        match resp.respond(notif_fd.as_raw_fd()) {
            Err(e) if e.errno() == Some(SeccompErrno::EINVAL) => {
                error!(
                    "[BUG][monitor] Failed to send seccomp response in an unexpected way: {}",
                    e
                );
            }
            _ => {}
        }
    })
    .expect("Monitor thread failed");
}

/// Check if we can switch to an arbitrary uid / gid
fn is_self_ugid_switchable() -> Result<bool> {
    let euid = unistd::geteuid();
    if euid.is_root() {
        // If we are root, we can always switch to any uid/gid
        return Ok(true);
    }

    // Try switching to a random 65534 uid/gid
    let is_switchable = std::thread::spawn(|| {
        // SAFETY: setuid does not violate memory safety
        if unsafe { libc::syscall(libc::SYS_setuid, 65534) } == 0 {
            return true;
        }
        if unsafe { libc::syscall(libc::SYS_setgid, 65534) } == 0 {
            return true;
        }
        return false;
    })
    .join()
    .map_err(|_| anyhow::anyhow!("Failed to join the uid/gid switch test thread"))?;

    Ok(is_switchable)
}

#[derive(Debug, thiserror::Error)]
enum SyscallError {
    /// Expected runtime error to be returned as an errno
    #[error("Syscall error: {0}")]
    Errno(Errno),
    /// Expected runtime error to be returned as an errno
    #[error("Cannot access the memory of pid {0}")]
    ProcessMemoryDenied(u32),
    /// Unrecoverable internal error that likely indicates a bug or unexpected environment.
    #[error(transparent)]
    Unexpected(anyhow::Error),
}

type SysResult<T> = std::result::Result<T, SyscallError>;

/// File descriptor number in the notified target process, not in Cage Box.
type TargetFd = i32;

impl From<PeekError> for SyscallError {
    fn from(e: PeekError) -> Self {
        match e {
            PeekError::SyscallError(errno) => SyscallError::Errno(errno),
            PeekError::ProcessMemoryDenied(pid) => SyscallError::ProcessMemoryDenied(pid),
            PeekError::Unexpected(err) => SyscallError::Unexpected(err),
        }
    }
}

impl From<anyhow::Error> for SyscallError {
    fn from(e: anyhow::Error) -> Self {
        if let Some(errno) = e.downcast_ref::<nix::Error>() {
            debug!("err {} due to {:?}", errno.desc(), e);
            return SyscallError::Errno(errno.clone());
        }
        if let Some(err) = e.downcast_ref::<SyscallError>() {
            debug!("Returning an error {err:?} due to {e:?}");
            match err {
                SyscallError::Errno(errno) => return SyscallError::Errno(errno.clone()),
                SyscallError::ProcessMemoryDenied(pid) => {
                    return SyscallError::ProcessMemoryDenied(*pid);
                }
                SyscallError::Unexpected(_) => return SyscallError::Unexpected(e),
            }
        }
        match e.downcast_ref::<PeekError>() {
            Some(PeekError::SyscallError(errno)) => SyscallError::Errno(errno.clone()),
            Some(PeekError::ProcessMemoryDenied(pid)) => SyscallError::ProcessMemoryDenied(*pid),
            Some(PeekError::Unexpected(_)) => SyscallError::Unexpected(e),
            None => SyscallError::Unexpected(e),
        }
    }
}

impl From<nix::Error> for SyscallError {
    fn from(e: nix::Error) -> Self {
        SyscallError::Errno(e)
    }
}

fn resolve_path_at<C: SeccompContext>(
    context: &C,
    dirfd: u64,
    pathname_ptr: u64,
) -> SysResult<FdBackedPath> {
    resolve_path_at_with_flags(context, dirfd, pathname_ptr, 0)
}

// Internal custom AT flags
/// Do the behavior of "\0" + AT_EMPTY_PATH regardless of pathname_ptr value.
const FORCE_AT_EMPTY_PATH: c_int = -0x10000 | libc::AT_EMPTY_PATH;

fn resolve_path_at_with_flags<C: SeccompContext>(
    context: &C,
    dirfd: u64,
    pathname_ptr: u64,
    flags: u64,
) -> SysResult<FdBackedPath> {
    // To be precise, AT_NO_AUTOMOUNT should be supported only by stat family,
    // but for simplicity, we just allow it for all f*at syscalls.
    let allowed = libc::AT_SYMLINK_NOFOLLOW
        | libc::AT_EMPTY_PATH
        | libc::AT_NO_AUTOMOUNT
        | FORCE_AT_EMPTY_PATH;
    if contains_any_bits(flags, !allowed as u64) {
        return Err(SyscallError::Errno(Errno::EOPNOTSUPP));
    }

    let (path, fd_backed_path_flag) = construct_pathbuf(context.pid(), dirfd, pathname_ptr, flags)
        .inspect_err(|e| {
            debug!("Failed to construct a path due to {e:?}");
        })?;
    Ok(FdBackedPath::open_for_target(
        &path,
        fd_backed_path_flag,
        context.tgid(),
        context.pid(),
    )?)
}

/// Opens a parent directory of the requested path for creating a new path there.
/// Returns a pair of the FdBackedPath of the parent directory and CString of the basename.
///
/// This functon returns EEXIST error if the path already exists.
fn resolve_parent_at_for_create<C: SeccompContext>(
    context: &C,
    dirfd: u64,
    pathname_ptr: u64,
) -> SysResult<(FdBackedPath, CString)> {
    resolve_parent_at_inner(context, dirfd, pathname_ptr, true)
}

/// Opens a parent directory of the requested path for creating a new path there.
/// Returns a pair of the FdBackedPath of the parent directory and CString of the basename.
fn resolve_parent_at<C: SeccompContext>(
    context: &C,
    dirfd: u64,
    pathname_ptr: u64,
) -> SysResult<(FdBackedPath, CString)> {
    resolve_parent_at_inner(context, dirfd, pathname_ptr, false)
}

fn resolve_parent_at_inner<C: SeccompContext>(
    context: &C,
    dirfd: u64,
    pathname_ptr: u64,
    fail_if_exists: bool,
) -> SysResult<(FdBackedPath, CString)> {
    let (pathbuf, _) = construct_pathbuf(context.pid(), dirfd, pathname_ptr, 0)?;
    if fail_if_exists && pathbuf.exists() {
        return Err(SyscallError::Errno(Errno::EEXIST));
    }
    let basename = pathbuf
        .file_name()
        .ok_or(SyscallError::Errno(Errno::EEXIST))
        .with_context(|| "basename is empty")?;

    let parent = pathbuf.parent().unwrap_or(Path::new("/"));
    let fd_backed_path = FdBackedPath::open_for_target(
        parent,
        FdBackedPathFlags::NONE,
        context.tgid(),
        context.pid(),
    )
    .with_context(|| "Failed to open the parent as FdBackedPath")?;

    let mut basename_bytes = basename.as_bytes().to_vec();
    if pathbuf.as_os_str().as_bytes().ends_with(b"/") {
        basename_bytes.push(b'/');
    }
    let basename_cstring =
        CString::new(basename_bytes).map_err(|_| SyscallError::Errno(Errno::EINVAL))?;

    Ok((fd_backed_path, basename_cstring))
}

/// Helper to construct a path that the target process refers to. The result path
/// is constructed using `/proc/<PID>/fd` as the base path.
fn construct_pathbuf(
    pid: u32,
    dirfd: u64,
    pathname_ptr: u64,
    open_flags: u64,
) -> SysResult<(PathBuf, FdBackedPathFlags)> {
    let open_flags = open_flags as c_int;

    let fd_backed_path_flags = if (open_flags & libc::AT_SYMLINK_NOFOLLOW) != 0 {
        FdBackedPathFlags::SYMLINKS_NO_FOLLOW
    } else {
        FdBackedPathFlags::NONE
    };

    let path_buf;
    if contains_all_bits(open_flags, FORCE_AT_EMPTY_PATH) {
        path_buf = PathBuf::new();
    } else {
        path_buf = copy_process_path(pid, pathname_ptr)
            .with_context(|| "[monitor] Failed to read path string from the target")?;
        if path_buf.is_empty() && !contains_all_bits(open_flags, libc::AT_EMPTY_PATH) {
            return Err(SyscallError::Errno(Errno::EINVAL));
        }
        if path_buf.is_absolute() {
            return Ok((path_buf, fd_backed_path_flags));
        }
    }

    let dir_path = if dirfd as i32 == libc::AT_FDCWD {
        get_process_cwd(pid)
    } else {
        get_process_fd_path(pid, dirfd as RawFd)
    };

    // Follow the behavior of f*at syscalls: If AT_EMPTY_PATH is set and
    // pathname is empty, open the directory referred to by dirfd as the path.
    if contains_all_bits(open_flags, libc::AT_EMPTY_PATH) && path_buf.is_empty() {
        // None since we should always follow /proc/fd/X to open the target.
        return Ok((dir_path, FdBackedPathFlags::NONE));
    }

    if !dir_path.is_dir() {
        return Err(SyscallError::Errno(Errno::ENOTDIR));
    }
    Ok((dir_path.join(path_buf), fd_backed_path_flags))
}

fn parse_ugid(raw: u64) -> SysResult<Option<u32>> {
    if raw == u64::MAX {
        Ok(None)
    } else if raw <= libc::gid_t::MAX as u64 {
        Ok(Some(raw as u32))
    } else {
        Err(SyscallError::Errno(Errno::EINVAL))
    }
}

#[repr(transparent)]
#[derive(Debug, Clone, Copy)]
struct StatBytes(nix::sys::stat::FileStat);

// SAFETY:
/// - FileStat is #[repr(C)]
/// - FileStat does not contain any implicit padding bytes. Only explicit padding.
/// - All fields of FileStat are NoUninit and Zeroable. (int or array of int)
unsafe impl NoUninit for StatBytes {}

#[repr(transparent)]
#[derive(Debug, Clone, Copy)]
struct UtimeBufBytes(libc::utimbuf);
// SAFETY:
// - utimbuf is #[repr(C)] and consists of integer fields (time_t)
// - Any bit pattern is valid for integers
unsafe impl bytemuck::Zeroable for UtimeBufBytes {}
unsafe impl bytemuck::AnyBitPattern for UtimeBufBytes {}

#[repr(transparent)]
#[derive(Debug, Clone, Copy)]
struct TimeValBytes(libc::timeval);
// SAFETY:
// - timeval is #[repr(C)] with integer fields (time_t, suseconds_t)
// - Any bit pattern is valid for these integers
unsafe impl bytemuck::Zeroable for TimeValBytes {}
unsafe impl bytemuck::AnyBitPattern for TimeValBytes {}

#[repr(transparent)]
#[derive(Debug, Clone, Copy)]
struct TimeSpecBytes(libc::timespec);
// SAFETY:
// - timespec is #[repr(C)] with integer fields (time_t, c_long)
// - Any bit pattern is valid for these integers
unsafe impl bytemuck::Zeroable for TimeSpecBytes {}
unsafe impl bytemuck::AnyBitPattern for TimeSpecBytes {}

fn parse_owner_group(owner_raw: u64, group_raw: u64) -> SysResult<(Option<Uid>, Option<Gid>)> {
    let owner = parse_ugid(owner_raw)?.map(Uid::from_raw);
    let group = parse_ugid(group_raw)?.map(Gid::from_raw);
    if owner.is_none() && group.is_none() {
        return Err(SyscallError::Errno(Errno::EINVAL));
    }
    Ok((owner, group))
}

trait SeccompContext {
    fn nr(&self) -> u32;
    fn arg(&self, index: usize) -> u64;
    fn pid(&self) -> u32;
    fn tgid(&self) -> u32;
    fn validate(&self) -> SysResult<()>;
}

#[derive(Debug)]
struct ScmpNotifReqContext<'fd> {
    req: ScmpNotifReq,
    notif_fd: BorrowedFd<'fd>,
    tgid: u32,
}

impl<'fd> SeccompContext for &ScmpNotifReqContext<'fd> {
    fn nr(&self) -> u32 {
        self.req.data.syscall.as_raw_syscall() as u32
    }
    fn arg(&self, index: usize) -> u64 {
        self.req.data.args[index]
    }
    fn pid(&self) -> u32 {
        self.req.pid
    }
    fn tgid(&self) -> u32 {
        self.tgid
    }
    fn validate(&self) -> SysResult<()> {
        notify_id_valid(self.notif_fd.as_raw_fd(), self.req.id).map_err(|e| {
            SyscallError::Errno(
                e.sysrawrc()
                    .map_or(Errno::EINVAL, |rc| Errno::from_raw(rc.abs())),
            )
        })
    }
}

/// A trait to change effective UID/GID and restore the original ones on drop.
trait UidGidRAII {
    fn set_eid_of(pid: u32) -> SysResult<Self>
    where
        Self: Sized;

    fn set_rid_of(pid: u32) -> SysResult<Self>
    where
        Self: Sized;
}

impl UidGidRAII for EffectiveUidGid {
    fn set_eid_of(pid: u32) -> SysResult<Self> {
        // TODO: we do not handle supplementary groups yet.
        let creds = get_process_credentials(pid)?;
        Ok(EffectiveUidGid::set(
            creds.effective_uid,
            creds.effective_gid,
        )?)
    }

    fn set_rid_of(pid: u32) -> SysResult<Self> {
        // TODO: we do not handle supplementary groups yet.
        let creds = get_process_credentials(pid)?;
        Ok(EffectiveUidGid::set(creds.real_uid, creds.real_gid)?)
    }
}

struct UgidNoOp;

impl UidGidRAII for UgidNoOp {
    fn set_eid_of(_pid: u32) -> SysResult<Self> {
        Ok(UgidNoOp)
    }
    fn set_rid_of(_pid: u32) -> SysResult<Self> {
        Ok(UgidNoOp)
    }
}

/// Represents a result of a syscall emulation by a seccomp notify
#[derive(Debug)]
enum NotifiedSyscallResult {
    /// Regular int result which should be returned to the target process as the
    /// result of the syscall
    Int(i64),
    /// File descriptior that should be injected to the target process. The FD
    /// number should be returned to the target process as the result of
    /// the syscall.
    Fd(OwnedFd),
    /// File descriptor that should be injected into a fixed target FD before
    /// continuing the notified syscall.
    FixedFdAndContinue {
        fd: OwnedFd,
        target_fd: TargetFd,
        flags: u32,
    },
    /// Continue the notified syscall in the target.
    Continue,
}

fn handle_path_syscall_with_exec<C: SeccompContext, Ugid: UidGidRAII>(
    req: C,
    policy: &impl Policy,
    exec_state: Option<&ExecRewriteState>,
    target_tty: Option<BorrowedFd<'_>>,
) -> SysResult<NotifiedSyscallResult> {
    debug!(
        "handling syscall {:?}",
        libseccomp::ScmpSyscall::from_raw_syscall(req.nr() as i32).get_name()
    );
    match req.nr() as i64 {
        libc::SYS_mknod => {
            let pathname_ptr = req.arg(0);
            let mode = req.arg(1) as libc::mode_t;
            let dev = req.arg(2) as libc::dev_t;
            handle_mknod::<_, Ugid>(req, policy, libc::AT_FDCWD as u64, pathname_ptr, mode, dev)
        }
        libc::SYS_mknodat => {
            let dirfd = req.arg(0);
            let pathname_ptr = req.arg(1);
            let mode = req.arg(2) as libc::mode_t;
            let dev = req.arg(3) as libc::dev_t;
            handle_mknod::<_, Ugid>(req, policy, dirfd, pathname_ptr, mode, dev)
        }
        libc::SYS_rename => {
            let oldpath = req.arg(0);
            let newpath = req.arg(1);
            handle_rename::<_, Ugid>(
                req,
                policy,
                libc::AT_FDCWD as u64,
                oldpath,
                libc::AT_FDCWD as u64,
                newpath,
            )
        }
        libc::SYS_renameat => {
            let olddirfd = req.arg(0);
            let oldpath = req.arg(1);
            let newdirfd = req.arg(2);
            let newpath = req.arg(3);
            handle_rename::<_, Ugid>(req, policy, olddirfd, oldpath, newdirfd, newpath)
        }
        libc::SYS_mkdir => {
            let (new_parent, name) =
                resolve_parent_at_for_create(&req, libc::AT_FDCWD as u64, req.arg(0))
                    .with_context(|| "Failed to resolve parent path for mkdir")?;

            if !policy.allows_path(&new_parent, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            // SAFETY: `name` is a valid pointer to a valid CString.
            syscall_wrap(unsafe {
                libc::syscall(
                    libc::SYS_mkdirat,
                    new_parent.fd().as_raw_fd(),
                    name.as_ptr(),
                    req.arg(1) as libc::mode_t,
                )
            })
        }
        libc::SYS_mkdirat => {
            let (new_parent, name) = resolve_parent_at_for_create(&req, req.arg(0), req.arg(1))
                .with_context(|| "Failed to resolve parent path for mkdirat")?;

            if !policy.allows_path(&new_parent, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            // SAFETY: `name` is a valid pointer to a valid CString.
            syscall_wrap(unsafe {
                libc::syscall(
                    libc::SYS_mkdirat,
                    new_parent.fd().as_raw_fd(),
                    name.as_ptr(),
                    req.arg(2) as libc::mode_t,
                )
            })
        }
        libc::SYS_rmdir => {
            let target = resolve_path_at_with_flags(
                &req,
                libc::AT_FDCWD as u64,
                req.arg(0),
                libc::AT_SYMLINK_NOFOLLOW as u64,
            )?;
            let (parent, name) = target.parent()?;

            if !policy.allows_path(&parent, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            // SAFETY: `name` is a valid pointer to a valid CString.
            syscall_wrap(unsafe {
                libc::syscall(
                    libc::SYS_unlinkat,
                    parent.fd().as_raw_fd(),
                    name.as_ptr(),
                    libc::AT_REMOVEDIR,
                )
            })
        }
        libc::SYS_utime => {
            let path = resolve_path_at(&req, libc::AT_FDCWD as u64, req.arg(0))?;
            if !policy.allows_path(&path, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let times_ptr = req.arg(1);
            let ts: [libc::timespec; 2];
            let timespec_ptr = if times_ptr == 0 {
                std::ptr::null()
            } else {
                let ub: UtimeBufBytes = copy_process_struct(req.pid(), times_ptr)?;
                ts = [
                    libc::timespec {
                        tv_sec: ub.0.actime,
                        tv_nsec: 0,
                    },
                    libc::timespec {
                        tv_sec: ub.0.modtime,
                        tv_nsec: 0,
                    },
                ];
                ts.as_ptr()
            };

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            // SAFETY: Calling utimensat via syscall is safe as it only updates
            // file timestamps and doesn't violate memory safety. The path is
            // empty as we use AT_EMPTY_PATH to operate on the file descriptor directly.
            syscall_wrap(unsafe {
                libc::syscall(
                    libc::SYS_utimensat,
                    path.fd().as_raw_fd(),
                    "\0".as_ptr(),
                    timespec_ptr,
                    libc::AT_EMPTY_PATH,
                )
            })
        }
        libc::SYS_utimes => {
            let path = resolve_path_at(&req, libc::AT_FDCWD as u64, req.arg(0))?;
            if !policy.allows_path(&path, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let times_ptr = req.arg(1);
            let ts: [libc::timespec; 2];
            let timespec_ptr = if times_ptr == 0 {
                std::ptr::null()
            } else {
                let tv0: TimeValBytes = copy_process_struct(req.pid(), times_ptr)?;
                let tv1: TimeValBytes = copy_process_struct(
                    req.pid(),
                    times_ptr + std::mem::size_of::<TimeValBytes>() as u64,
                )?;
                ts = [
                    libc::timespec {
                        tv_sec: tv0.0.tv_sec,
                        tv_nsec: (tv0.0.tv_usec as i64 * 1000),
                    },
                    libc::timespec {
                        tv_sec: tv1.0.tv_sec,
                        tv_nsec: (tv1.0.tv_usec as i64 * 1000),
                    },
                ];
                ts.as_ptr()
            };

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            // SAFETY: Calling utimensat via syscall is safe as it only updates
            // file timestamps and doesn't violate memory safety. The path is
            // empty as we use AT_EMPTY_PATH to operate on the file descriptor directly.
            syscall_wrap(unsafe {
                libc::syscall(
                    libc::SYS_utimensat,
                    path.fd().as_raw_fd(),
                    "\0".as_ptr(),
                    timespec_ptr,
                    libc::AT_EMPTY_PATH,
                )
            })
        }
        libc::SYS_futimesat => {
            let dirfd = req.arg(0);
            let path = resolve_path_at(&req, dirfd, req.arg(1))?;
            if !policy.allows_path(&path, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let times_ptr = req.arg(2);
            let ts: [libc::timespec; 2];
            let timespec_ptr = if times_ptr == 0 {
                std::ptr::null()
            } else {
                let tv0: TimeValBytes = copy_process_struct(req.pid(), times_ptr)?;
                let tv1: TimeValBytes = copy_process_struct(
                    req.pid(),
                    times_ptr + std::mem::size_of::<TimeValBytes>() as u64,
                )?;
                ts = [
                    libc::timespec {
                        tv_sec: tv0.0.tv_sec,
                        tv_nsec: (tv0.0.tv_usec as i64 * 1000),
                    },
                    libc::timespec {
                        tv_sec: tv1.0.tv_sec,
                        tv_nsec: (tv1.0.tv_usec as i64 * 1000),
                    },
                ];
                ts.as_ptr()
            };

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            // SAFETY: Calling utimensat via syscall is safe as it only updates
            // file timestamps and doesn't violate memory safety. The path is
            // empty as we use AT_EMPTY_PATH to operate on the file descriptor directly.
            syscall_wrap(unsafe {
                libc::syscall(
                    libc::SYS_utimensat,
                    path.fd().as_raw_fd(),
                    "\0".as_ptr(),
                    timespec_ptr,
                    libc::AT_EMPTY_PATH,
                )
            })
        }
        libc::SYS_utimensat => {
            let dirfd = req.arg(0);
            let pathname_ptr = req.arg(1);
            let times_ptr = req.arg(2);
            let mut flags = req.arg(3) as c_int;

            let ts: [libc::timespec; 2];
            let timespec_ptr = if times_ptr == 0 {
                std::ptr::null()
            } else {
                let ts0: TimeSpecBytes = copy_process_struct(req.pid(), times_ptr)?;
                let ts1: TimeSpecBytes = copy_process_struct(
                    req.pid(),
                    times_ptr + std::mem::size_of::<TimeSpecBytes>() as u64,
                )?;
                ts = [ts0.0, ts1.0];
                ts.as_ptr()
            };

            // pathname_ptr being NULL requires a legacy Linux-specific behavior; the syscall
            // should operate on the file referred to by dirfd just like AT_EMPTY_PATH.
            if pathname_ptr == 0 {
                flags |= FORCE_AT_EMPTY_PATH;
            }

            let path = resolve_path_at_with_flags(&req, dirfd, pathname_ptr, flags as u64)?;
            if !policy.allows_path(&path, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            // SAFETY: Calling utimensat via syscall is safe as it only updates
            // file timestamps and doesn't violate memory safety. The path is
            // empty as we use AT_EMPTY_PATH to operate on the file descriptor directly.
            syscall_wrap(unsafe {
                libc::syscall(
                    libc::SYS_utimensat,
                    path.fd().as_raw_fd(),
                    "\0".as_ptr(),
                    timespec_ptr,
                    libc::AT_EMPTY_PATH,
                )
            })
        }
        libc::SYS_chmod => {
            let path = resolve_path_at(&req, libc::AT_FDCWD as u64, req.arg(0))?;
            if !policy.allows_path(&path, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            let mode = req.arg(1) as libc::mode_t;
            nix::sys::stat::fchmodat(
                None,
                path.cpath(),
                Mode::from_bits(mode).ok_or(SyscallError::Errno(Errno::EINVAL))?,
                FchmodatFlags::FollowSymlink,
            )?;
            Ok(NotifiedSyscallResult::Int(0))
        }
        libc::SYS_fchmodat => {
            let dirfd = req.arg(0);
            let path = resolve_path_at(&req, dirfd, req.arg(1))?;
            if !policy.allows_path(&path, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            let mode = req.arg(2) as libc::mode_t;
            // Note: the kernel fchmodat does not recognize any flags, which are
            // emulated by glibc
            nix::sys::stat::fchmodat(
                Some(dirfd as RawFd),
                path.cpath(),
                Mode::from_bits(mode).ok_or(SyscallError::Errno(Errno::EINVAL))?,
                FchmodatFlags::FollowSymlink,
            )?;
            Ok(NotifiedSyscallResult::Int(0))
        }
        libc::SYS_fchmodat2 => {
            let dirfd = req.arg(0);
            let mode = req.arg(2) as libc::mode_t;
            let flags = req.arg(3);
            let path = resolve_path_at_with_flags(&req, dirfd, req.arg(1), flags)?;

            if !policy.allows_path(&path, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            // SAFETY: Calling fchmodat2 via syscall is safe as it only updates
            // file permissions and doesn't violate memory safety.
            return syscall_wrap(unsafe {
                libc::syscall(
                    libc::SYS_fchmodat2,
                    path.fd().as_raw_fd(),
                    "\0".as_ptr(),
                    mode,
                    libc::AT_EMPTY_PATH,
                )
            });
        }
        libc::SYS_chown => {
            let path = resolve_path_at(&req, libc::AT_FDCWD as u64, req.arg(0))?;
            if !policy.allows_path(&path, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let (owner, group) = parse_owner_group(req.arg(1), req.arg(2))?;
            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            fchownat(
                Some(path.fd().as_raw_fd()),
                "",
                owner,
                group,
                AtFlags::AT_EMPTY_PATH,
            )?;
            Ok(NotifiedSyscallResult::Int(0))
        }
        libc::SYS_lchown => {
            let path = resolve_path_at_with_flags(
                &req,
                libc::AT_FDCWD as u64,
                req.arg(0),
                libc::AT_SYMLINK_NOFOLLOW as u64,
            )?;

            if !policy.allows_path(&path, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let (owner, group) = parse_owner_group(req.arg(1), req.arg(2))?;
            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            fchownat(
                Some(path.fd().as_raw_fd()),
                "",
                owner,
                group,
                AtFlags::AT_EMPTY_PATH,
            )?;
            Ok(NotifiedSyscallResult::Int(0))
        }
        libc::SYS_fchownat => {
            let path = resolve_path_at_with_flags(&req, req.arg(0), req.arg(1), req.arg(4))?;
            if !policy.allows_path(&path, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let (owner, group) = parse_owner_group(req.arg(2), req.arg(3))?;
            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            fchownat(
                Some(path.fd().as_raw_fd()),
                "",
                owner,
                group,
                AtFlags::AT_EMPTY_PATH,
            )?;
            Ok(NotifiedSyscallResult::Int(0))
        }
        libc::SYS_access => {
            let path = resolve_path_at(&req, libc::AT_FDCWD as u64, req.arg(0))?;
            if !policy.allows_path(&path, Permissions::empty()) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            // access checks are done against the real uid/gid
            let _ugid_guard = Ugid::set_rid_of(req.pid())?;
            req.validate()?;

            let mode = req.arg(1) as c_int;
            let access_mode: AccessFlags =
                AccessFlags::from_bits(mode).ok_or(SyscallError::Errno(Errno::EINVAL))?;

            faccessat(
                Some(path.fd().as_raw_fd()),
                "",
                access_mode,
                AtFlags::AT_EMPTY_PATH | AtFlags::AT_EACCESS,
            )?;
            Ok(NotifiedSyscallResult::Int(0))
        }
        libc::SYS_faccessat => {
            let dirfd = req.arg(0);
            let path = resolve_path_at(&req, dirfd, req.arg(1))?;
            if !policy.allows_path(&path, Permissions::empty()) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            // access checks are done against the real uid/gid
            let _ugid_guard = Ugid::set_rid_of(req.pid())?;
            req.validate()?;

            let mode = req.arg(2) as c_int;
            let flags = req.arg(3);
            if flags != 0 {
                return Err(SyscallError::Errno(Errno::EOPNOTSUPP));
            }

            let access_mode =
                AccessFlags::from_bits(mode).ok_or(SyscallError::Errno(Errno::EINVAL))?;

            faccessat(
                Some(path.fd().as_raw_fd()),
                "",
                access_mode,
                AtFlags::AT_EMPTY_PATH | AtFlags::AT_EACCESS,
            )?;
            Ok(NotifiedSyscallResult::Int(0))
        }
        libc::SYS_faccessat2 => {
            let dirfd = req.arg(0);
            let pathname = req.arg(1);
            let mode = req.arg(2) as c_int;
            let flags = req.arg(3);
            if contains_all_bits(flags, libc::AT_EACCESS as u64) {
                return Err(SyscallError::Errno(Errno::EOPNOTSUPP));
            }
            let path = resolve_path_at_with_flags(&req, dirfd, pathname, flags)?;
            if !policy.allows_path(&path, Permissions::empty()) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            // access checks are done against the real uid/gid
            let _ugid_guard = Ugid::set_rid_of(req.pid())?;
            req.validate()?;

            let access_mode =
                AccessFlags::from_bits(mode).ok_or(SyscallError::Errno(Errno::EINVAL))?;
            faccessat(
                Some(path.fd().as_raw_fd()),
                "",
                access_mode,
                AtFlags::AT_EMPTY_PATH | AtFlags::AT_EACCESS,
            )?;
            Ok(NotifiedSyscallResult::Int(0))
        }
        libc::SYS_truncate => {
            let path = resolve_path_at(&req, libc::AT_FDCWD as u64, req.arg(0))?;
            if !policy.allows_path(&path, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            let length = req.arg(1);
            if length > i64::MAX as u64 {
                return Err(SyscallError::Errno(Errno::EINVAL));
            }
            let length = length as libc::off_t;

            truncate(path.cpath(), length)?;
            Ok(NotifiedSyscallResult::Int(0))
        }
        libc::SYS_setxattr => {
            let path = resolve_path_at(&req, libc::AT_FDCWD as u64, req.arg(0))?;
            if !policy.allows_path(&path, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let name_ptr = req.arg(1);
            if name_ptr == 0 {
                return Err(SyscallError::Errno(Errno::EFAULT));
            }
            let name_bytes = copy_process_string(req.pid(), name_ptr)?;
            let name = CString::new(name_bytes).map_err(|_| SyscallError::Errno(Errno::EINVAL))?;

            let value_ptr = req.arg(2);
            let size = req.arg(3) as usize;
            if size > XATTR_SIZE_LIMIT {
                return Err(SyscallError::Errno(Errno::E2BIG));
            }

            let value = copy_process_bytes(req.pid(), value_ptr, size)?;
            let flags = req.arg(4) as c_int;

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            // SAFETY: setxattr is safe as it only sets extended attributes.
            // All pointers passed are valid: path.cpath() is a CString,
            // name is a CString, and value is a byte buffer.
            syscall_wrap(unsafe {
                libc::setxattr(
                    path.cpath().as_ptr(),
                    name.as_ptr(),
                    value.as_ptr() as *const libc::c_void,
                    size as libc::size_t,
                    flags,
                ) as c_long
            })
        }
        libc::SYS_lsetxattr => {
            // lsetxattr is challenging to implement securely without suffering from TOCTOU,
            // because we don't have such a system call like fsetxattrat. To open symlnks safely,
            // we want to open it with O_PATH|O_NOFOLLOW, but then we cannot use the fd to
            // call fsetxattr. So for now, we just deny lsetxattr calls.
            return Err(SyscallError::Errno(Errno::EOPNOTSUPP));
        }
        libc::SYS_stat => {
            let path = resolve_path_at(&req, libc::AT_FDCWD as u64, req.arg(0))?;
            if !policy.allows_path(&path, Permissions::empty()) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let statbuf_addr = req.arg(1);
            if statbuf_addr == 0 {
                return Err(SyscallError::Errno(Errno::EFAULT));
            }

            req.validate()?;

            let mut mem = ProcessMemory::open(req.pid())?;

            req.validate()?;

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            let stat_result = fstat(path.fd().as_raw_fd())?;

            let stat_bytes = StatBytes(stat_result);
            mem.write(statbuf_addr, &stat_bytes)?;
            Ok(NotifiedSyscallResult::Int(0))
        }
        libc::SYS_newfstatat => {
            let dirfd = req.arg(0);
            let pathname = req.arg(1);
            let statbuf_addr = req.arg(2);
            let flags = req.arg(3);

            if statbuf_addr == 0 {
                return Err(SyscallError::Errno(Errno::EFAULT));
            }

            let path = resolve_path_at_with_flags(&req, dirfd, pathname, flags)?;
            if !policy.allows_path(&path, Permissions::empty()) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            req.validate()?;

            let mut mem = ProcessMemory::open(req.pid())?;

            req.validate()?;

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            let stat_result = fstat(path.fd().as_raw_fd())?;

            let stat_bytes = StatBytes(stat_result);
            mem.write(statbuf_addr, &stat_bytes)?;
            Ok(NotifiedSyscallResult::Int(0))
        }
        libc::SYS_unlink => {
            let target = resolve_path_at_with_flags(
                &req,
                libc::AT_FDCWD as u64,
                req.arg(0),
                libc::AT_SYMLINK_NOFOLLOW as u64,
            )?;
            let (parent, name) = target.parent()?;

            if !policy.allows_path(&parent, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            // SAFETY: `name` is a valid pointer to a valid CString.
            syscall_wrap(unsafe {
                libc::syscall(
                    libc::SYS_unlinkat,
                    parent.fd().as_raw_fd(),
                    name.as_ptr(),
                    0,
                )
            })
        }
        libc::SYS_unlinkat => {
            let dirfd = req.arg(0);
            let pathname_ptr = req.arg(1);
            let flags = req.arg(2);

            if contains_any_bits(flags, !(libc::AT_REMOVEDIR as u64)) {
                return Err(SyscallError::Errno(Errno::EOPNOTSUPP));
            }

            let target = resolve_path_at_with_flags(
                &req,
                dirfd,
                pathname_ptr,
                libc::AT_SYMLINK_NOFOLLOW as u64,
            )?;

            let (parent, name) = target.parent()?;

            if !policy.allows_path(&parent, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;

            // SAFETY: `name` is a valid pointer to a valid CString.
            syscall_wrap(unsafe {
                libc::syscall(
                    libc::SYS_unlinkat,
                    parent.fd().as_raw_fd(),
                    name.as_ptr(),
                    flags as c_int,
                )
            })
        }
        libc::SYS_link => {
            let oldpath = req.arg(0);
            let newpath = req.arg(1);
            handle_link::<_, Ugid>(
                req,
                policy,
                libc::AT_FDCWD as u64,
                oldpath,
                libc::AT_FDCWD as u64,
                newpath,
                0,
            )
        }
        libc::SYS_linkat => {
            let olddirfd = req.arg(0);
            let oldpath = req.arg(1);
            let newdirfd = req.arg(2);
            let newpath = req.arg(3);
            let flags = req.arg(4) as c_int;
            handle_link::<_, Ugid>(req, policy, olddirfd, oldpath, newdirfd, newpath, flags)
        }
        libc::SYS_symlink => {
            let target_ptr = req.arg(0);
            let linkpath_ptr = req.arg(1);
            handle_symlink::<_, Ugid>(req, policy, target_ptr, libc::AT_FDCWD as u64, linkpath_ptr)
        }
        libc::SYS_symlinkat => {
            let target_ptr = req.arg(0);
            let dirfd = req.arg(1);
            let linkpath_ptr = req.arg(2);
            handle_symlink::<_, Ugid>(req, policy, target_ptr, dirfd, linkpath_ptr)
        }
        // This syscall is implemented but not monitored yet, since we monitor
        // this only in the interactive mode
        libc::SYS_open => {
            let pathname_ptr = req.arg(0);
            let oflags = nix::fcntl::OFlag::from_bits_retain(req.arg(1) as i32);
            let mode = nix::sys::stat::Mode::from_bits_retain(req.arg(2) as u32);
            let fd = handle_open::<_, Ugid>(
                req,
                policy,
                libc::AT_FDCWD as u64,
                pathname_ptr,
                oflags,
                mode,
                target_tty,
            )?;
            Ok(NotifiedSyscallResult::Fd(fd))
        }
        // This syscall is implemented but not monitored yet, since we monitor
        // this only in the interactive mode
        libc::SYS_openat => {
            let dirfd = req.arg(0);
            let pathname_ptr = req.arg(1);
            let oflags = nix::fcntl::OFlag::from_bits_retain(req.arg(2) as i32);
            let mode = nix::sys::stat::Mode::from_bits_retain(req.arg(3) as u32);
            let fd =
                handle_open::<_, Ugid>(req, policy, dirfd, pathname_ptr, oflags, mode, target_tty)?;
            Ok(NotifiedSyscallResult::Fd(fd))
        }
        // This syscall is implemented but not monitored yet, since we monitor
        // this only in the interactive mode
        libc::SYS_openat2 => {
            // openat2 is complex to implement. We don't support it now.
            debug!("openat2 is not implemented");
            Err(SyscallError::Errno(Errno::EOPNOTSUPP))
        }
        libc::SYS_execveat => handle_execveat::<_, Ugid>(req, policy, exec_state),
        libc::SYS_readlink => {
            let pathname_ptr = req.arg(0);
            let buf_ptr = req.arg(1);
            let bufsiz = req.arg(2) as usize;
            handle_readlink::<_, Ugid>(
                req,
                policy,
                exec_state,
                libc::AT_FDCWD as u64,
                pathname_ptr,
                buf_ptr,
                bufsiz,
            )
        }
        libc::SYS_readlinkat => {
            let dirfd = req.arg(0);
            let pathname_ptr = req.arg(1);
            let buf_ptr = req.arg(2);
            let bufsiz = req.arg(3) as usize;
            handle_readlink::<_, Ugid>(
                req,
                policy,
                exec_state,
                dirfd,
                pathname_ptr,
                buf_ptr,
                bufsiz,
            )
        }
        _ => {
            return Err(SyscallError::Errno(Errno::EPERM));
        }
    }
}

fn handle_link<C: SeccompContext, Ugid: UidGidRAII>(
    req: C,
    policy: &impl Policy,
    olddirfd: u64,
    oldpath_ptr: u64,
    newdirfd: u64,
    newpath_ptr: u64,
    flags: i32,
) -> SysResult<NotifiedSyscallResult> {
    const ALLOWED_FLAGS: i32 = libc::AT_EMPTY_PATH | libc::AT_SYMLINK_FOLLOW;

    if (flags & !ALLOWED_FLAGS) != 0 {
        return Err(SyscallError::Errno(Errno::EINVAL));
    }

    let resolve_flags = if (flags & libc::AT_SYMLINK_FOLLOW) == 0 {
        libc::AT_SYMLINK_NOFOLLOW
    } else {
        0
    } | (flags & libc::AT_EMPTY_PATH);

    let old_path = resolve_path_at_with_flags(&req, olddirfd, oldpath_ptr, resolve_flags as u64)?;

    let (new_parent, name) = resolve_parent_at_for_create(&req, newdirfd, newpath_ptr)?;

    if !policy.allows_path(&old_path, Permissions::READ) {
        return Err(SyscallError::Errno(Errno::EPERM));
    }
    if !policy.allows_path(&new_parent, Permissions::WRITE) {
        return Err(SyscallError::Errno(Errno::EPERM));
    }
    if !policy.left_allows_right_permissions(&old_path, &new_parent) {
        return Err(SyscallError::Errno(Errno::EXDEV));
    }

    let _ugid_guard = Ugid::set_eid_of(req.pid())?;
    req.validate()?;

    // SAFETY: `name` and `old_path` are valid pointers to valid CStrings.
    syscall_wrap(unsafe {
        libc::syscall(
            libc::SYS_linkat,
            libc::AT_FDCWD,
            old_path.cpath().as_ptr(),
            new_parent.fd().as_raw_fd(),
            name.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    })
}

fn handle_symlink<C: SeccompContext, Ugid: UidGidRAII>(
    req: C,
    policy: &impl Policy,
    target_ptr: u64,
    dirfd: u64,
    pathname_ptr: u64,
) -> SysResult<NotifiedSyscallResult> {
    if target_ptr == 0 {
        return Err(SyscallError::Errno(Errno::EFAULT));
    }
    let target_bytes = copy_process_string(req.pid(), target_ptr)?;
    let target = CString::new(target_bytes).map_err(|_| SyscallError::Errno(Errno::EINVAL))?;

    let (new_parent, name) = resolve_parent_at_for_create(&req, dirfd, pathname_ptr)
        .with_context(|| "Failed to resolve parent path for symlink/symlinkat")?;

    if !policy.allows_path(&new_parent, Permissions::WRITE) {
        return Err(SyscallError::Errno(Errno::EPERM));
    }

    let _ugid_guard = Ugid::set_eid_of(req.pid())?;
    req.validate()?;

    nix::unistd::symlinkat(
        target.as_c_str(),
        Some(new_parent.fd().as_raw_fd()),
        name.as_c_str(),
    )?;
    Ok(NotifiedSyscallResult::Int(0))
}

fn handle_readlink<C: SeccompContext, Ugid: UidGidRAII>(
    req: C,
    policy: &impl Policy,
    exec_state: Option<&ExecRewriteState>,
    dirfd: u64,
    pathname_ptr: u64,
    buf_ptr: u64,
    bufsiz: usize,
) -> SysResult<NotifiedSyscallResult> {
    if bufsiz == 0 {
        return Err(SyscallError::Errno(Errno::EINVAL));
    }
    if buf_ptr == 0 {
        return Err(SyscallError::Errno(Errno::EFAULT));
    }

    let (path_buf, fd_flags) = construct_pathbuf(
        req.pid(),
        dirfd,
        pathname_ptr,
        libc::AT_SYMLINK_NOFOLLOW as u64,
    )?;
    let path = FdBackedPath::open_for_target(&path_buf, fd_flags, req.tgid(), req.pid())?;
    if !policy.allows_path(&path, Permissions::empty()) {
        return Err(SyscallError::Errno(Errno::EPERM));
    }

    req.validate()?;
    let mut mem = ProcessMemory::open(req.pid())?;
    req.validate()?;

    let _ugid_guard = Ugid::set_eid_of(req.pid())?;

    // The resolved fd is O_PATH|O_NOFOLLOW on the final component. Reject
    // non-symlinks with EINVAL to match readlink(2), rather than relying on the
    // errno produced by an empty-path readlinkat against a non-symlink fd.
    let stat = fstat(path.fd().as_raw_fd())?;
    if !nix::sys::stat::SFlag::from_bits_truncate(stat.st_mode)
        .contains(nix::sys::stat::SFlag::S_IFLNK)
    {
        return Err(SyscallError::Errno(Errno::EINVAL));
    }

    let self_leaf = proc_self_leaf_kind(&path_buf);
    let result_bytes: Vec<u8> = match self_leaf {
        // `/proc/self` and `/proc/thread-self` are resolved by the kernel against
        // the monitor process. Emulate it for the target process
        Some(kind) if fd_on_procfs(path.fd()) => match kind {
            ProcSelfLeaf::Process => req.tgid().to_string().into_bytes(),
            ProcSelfLeaf::Thread => format!("{}/task/{}", req.tgid(), req.pid()).into_bytes(),
        },
        // Regular path
        _ => {
            let raw = readlinkat(Some(path.fd().as_raw_fd()), "")?;
            // If the leaf is a memfd we injected for an exec (e.g. the target's
            // own `/proc/<pid>/exe`), report the original executable path so
            // binaries that inspect their realpath behave normally.
            match exec_state
                .and_then(|state| memfd_original_path(state, &path_buf, raw.as_bytes(), &req))
            {
                Some(original) => original.as_os_str().as_bytes().to_vec(),
                None => raw.as_bytes().to_vec(),
            }
        }
    };
    let write_len = result_bytes.len().min(bufsiz);

    mem.write_bytes(buf_ptr, &result_bytes[..write_len])?;

    Ok(NotifiedSyscallResult::Int(write_len as i64))
}

fn memfd_original_path<C: SeccompContext>(
    exec_state: &ExecRewriteState,
    path_buf: &Path,
    raw: &[u8],
    req: &C,
) -> Option<PathBuf> {
    if !raw.ends_with(b" (deleted)") {
        return None;
    }
    let leaf = path_buf.file_name()?;
    let parent = path_buf.parent().unwrap_or_else(|| Path::new("/"));
    let parent_path =
        FdBackedPath::open_for_target(parent, FdBackedPathFlags::NONE, req.tgid(), req.pid())
            .ok()?;
    // Following the leaf (no O_NOFOLLOW) resolves the magic link to the memfd.
    let target_fd = nix::fcntl::openat(
        Some(parent_path.fd().as_raw_fd()),
        Path::new(leaf),
        OFlag::O_PATH | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    // SAFETY: openat returned a new owned descriptor.
    let target_fd = unsafe { OwnedFd::from_raw_fd(target_fd) };
    let stat = fstat(target_fd.as_raw_fd()).ok()?;
    exec_state.lookup_memfd_path(stat.st_dev, stat.st_ino)
}

enum ProcSelfLeaf {
    /// `/proc/self`, which resolves to the caller's thread-group id.
    Process,
    /// `/proc/thread-self`, which resolves to `<tgid>/task/<tid>`.
    Thread,
}

fn proc_self_leaf_kind(path: &Path) -> Option<ProcSelfLeaf> {
    match path.components().next_back()? {
        std::path::Component::Normal(name) if name == "self" => Some(ProcSelfLeaf::Process),
        std::path::Component::Normal(name) if name == "thread-self" => Some(ProcSelfLeaf::Thread),
        _ => None,
    }
}

/// Returns whether `fd` resides on a `proc` filesystem, used to distinguish the
/// real `/proc/self` magic link from an unrelated symlink literally named `self`.
fn fd_on_procfs(fd: BorrowedFd<'_>) -> bool {
    nix::sys::statfs::fstatfs(fd)
        .map(|s| s.filesystem_type() == nix::sys::statfs::PROC_SUPER_MAGIC)
        .unwrap_or(false)
}

fn handle_execveat<C: SeccompContext, Ugid: UidGidRAII>(
    req: C,
    policy: &impl Policy,
    exec_state: Option<&ExecRewriteState>,
) -> SysResult<NotifiedSyscallResult> {
    let Some(exec_state) = exec_state else {
        return Ok(NotifiedSyscallResult::Continue);
    };
    let tid = req.pid();
    let dirfd = req.arg(0) as RawFd;
    let pathname_ptr = req.arg(1);
    let flags = req.arg(4) as c_int;
    let Some(result) = exec_state.with_pending(tid, |pending| {
        pending.mark_notified();

        if dirfd != pending.reserved_fd {
            return Err(SyscallError::Errno(Errno::EPERM));
        }
        if flags != libc::AT_EMPTY_PATH {
            return Err(SyscallError::Errno(Errno::EPERM));
        }
        let pathname = copy_process_string(req.pid(), pathname_ptr)?;
        if !pathname.is_empty() {
            return Err(SyscallError::Errno(Errno::EPERM));
        }
        let executable_stat = fstat(pending.executable.fd().as_raw_fd())?;
        if !is_executable_file_mode(executable_stat.st_mode) {
            return Err(SyscallError::Errno(Errno::EACCES));
        }
        if !policy.allows_path(&pending.executable, Permissions::EXECUTE) {
            return Err(SyscallError::Errno(Errno::EPERM));
        }

        let header = {
            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;
            faccessat(
                Some(pending.executable.fd().as_raw_fd()),
                "",
                AccessFlags::X_OK,
                AtFlags::AT_EMPTY_PATH | AtFlags::AT_EACCESS,
            )?;
            read_executable_header(&pending.executable)?
        };
        let parsed = shebang::parse(&header)?;
        let (fd, injected_flags) = if let Some(first_shebang) = parsed {
            validate_shebang_chain::<_, Ugid>(&req, policy, first_shebang.clone())?;
            let helper_path =
                std::env::current_exe().context("failed to resolve Cage Box helper executable")?;
            let trampoline =
                shebang::build_trampoline(&helper_path, &pending.invoked_path, &first_shebang)?;
            let fd = executable_memfd_from_bytes(&trampoline)?;
            (fd, 0)
        } else {
            let fd = exec_state.executable_memfd(&pending.executable, || {
                let _ugid_guard =
                    Ugid::set_eid_of(req.pid()).map_err(|error| anyhow::Error::new(error))?;
                let fd = open(
                    pending.executable.path(),
                    OFlag::O_RDONLY | OFlag::O_CLOEXEC,
                    Mode::empty(),
                )
                .context("failed to open executable for memfd copy")?;
                // SAFETY: open returns a new file descriptor owned by this process.
                Ok(unsafe { OwnedFd::from_raw_fd(fd) })
            })?;
            // Remember this memfd's identity so a later readlink of the target's
            // memfd-backed `/proc/<pid>/exe` can report the real executable path
            // rather than `/memfd:cage-box-exec (deleted)`.
            if let (Ok(original), Ok(memfd_stat)) =
                (pending.executable.destination(), fstat(fd.as_raw_fd()))
            {
                exec_state.record_memfd_path(memfd_stat.st_dev, memfd_stat.st_ino, original);
            }
            (fd, libc::O_CLOEXEC as u32)
        };
        Ok(NotifiedSyscallResult::FixedFdAndContinue {
            fd,
            target_fd: pending.reserved_fd,
            flags: injected_flags,
        })
    }) else {
        warn!(
            "Organic execveat is not supported by Cage Box yet. Please report your use case if this blocks a real application."
        );
        return Err(SyscallError::Errno(Errno::EPERM));
    };

    result
}

fn validate_shebang_chain<C: SeccompContext, Ugid: UidGidRAII>(
    req: &C,
    policy: &impl Policy,
    first: Shebang,
) -> SysResult<()> {
    let mut current = PathBuf::from(first.interpreter);
    let mut expansions = 1;
    loop {
        let executable =
            open_executable_for_target(unistd::Pid::from_raw(req.pid() as i32), current.clone())?;
        let stat = fstat(executable.fd().as_raw_fd())?;
        if !is_executable_file_mode(stat.st_mode) {
            return Err(SyscallError::Errno(Errno::EACCES));
        }
        if !policy.allows_path(&executable, Permissions::READ)
            || !policy.allows_path(&executable, Permissions::EXECUTE)
        {
            return Err(SyscallError::Errno(Errno::EPERM));
        }

        let header = {
            let _ugid_guard = Ugid::set_eid_of(req.pid())?;
            req.validate()?;
            faccessat(
                Some(executable.fd().as_raw_fd()),
                "",
                AccessFlags::X_OK,
                AtFlags::AT_EMPTY_PATH | AtFlags::AT_EACCESS,
            )?;
            read_executable_header(&executable)?
        };
        let Some(next) = shebang::parse(&header)? else {
            return Ok(());
        };
        if expansions == BINPRM_MAX_RECURSION {
            return Err(SyscallError::Errno(Errno::ELOOP));
        }
        expansions += 1;
        current = PathBuf::from(next.interpreter);
    }
}

fn read_executable_header(executable: &FdBackedPath) -> SysResult<Vec<u8>> {
    let fd = open(
        executable.path(),
        OFlag::O_RDONLY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    // SAFETY: open returned a fresh descriptor owned by this process.
    let mut file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let mut header = Vec::with_capacity(BINPRM_BUF_SIZE);
    file.by_ref()
        .take(BINPRM_BUF_SIZE as u64)
        .read_to_end(&mut header)
        .context("failed to read executable header")?;
    Ok(header)
}

fn is_executable_file_mode(mode: libc::mode_t) -> bool {
    mode & libc::S_IFMT == libc::S_IFREG
        && mode & (libc::S_IXUSR | libc::S_IXGRP | libc::S_IXOTH) != 0
}

fn handle_mknod<C: SeccompContext, Ugid: UidGidRAII>(
    req: C,
    policy: &impl Policy,
    dirfd: u64,
    pathname_ptr: u64,
    mode: libc::mode_t,
    dev: libc::dev_t,
) -> SysResult<NotifiedSyscallResult> {
    if mode & libc::S_IFMT == libc::S_IFCHR
        && is_protected_tty_device(dev, current_controlling_terminal_device())
    {
        // Opening either a 5:0 /dev/tty alias or the monitor's underlying tty
        // device would expose the monitor's controlling terminal.
        return Err(SyscallError::Errno(Errno::EPERM));
    }

    let (new_parent, name) = resolve_parent_at_for_create(&req, dirfd, pathname_ptr)
        .with_context(|| "Failed to resolve parent path for mknod/mknodat")?;

    if !policy.allows_path(&new_parent, Permissions::WRITE) {
        return Err(SyscallError::Errno(Errno::EPERM));
    }

    let _ugid_guard = Ugid::set_eid_of(req.pid())?;
    req.validate()?;

    // SAFETY: `name` is a valid pointer to a valid CString.
    syscall_wrap(unsafe {
        libc::syscall(
            libc::SYS_mknodat,
            new_parent.fd().as_raw_fd(),
            name.as_ptr(),
            mode,
            dev,
        )
    })
}

fn current_controlling_terminal_device() -> Option<libc::dev_t> {
    let fd = open(
        "/dev/tty",
        OFlag::O_RDONLY | OFlag::O_NOCTTY | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    // SAFETY: open returned a fresh descriptor owned by this process.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut device: libc::c_uint = 0;
    // SAFETY: TIOCGDEV writes an unsigned device number to the valid pointer.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCGDEV, &mut device) } != 0 {
        return None;
    }
    Some(device.into())
}

fn is_protected_tty_device(device: libc::dev_t, controlling_terminal: Option<libc::dev_t>) -> bool {
    device == makedev(5, 0) || controlling_terminal == Some(device)
}

fn handle_open<C: SeccompContext, Ugid: UidGidRAII>(
    req: C,
    policy: &impl Policy,
    dirfd: u64,
    pathname_ptr: u64,
    oflags: nix::fcntl::OFlag,
    mode: nix::sys::stat::Mode,
    target_tty: Option<BorrowedFd<'_>>,
) -> Result<OwnedFd, SyscallError> {
    const ALLOWED_FLAGS: i32 = libc::O_APPEND
        | libc::O_ASYNC
        | libc::O_CLOEXEC
        | libc::O_CREAT
        | libc::O_DIRECT
        | libc::O_DIRECTORY
        | libc::O_DSYNC
        | libc::O_EXCL
        | libc::O_LARGEFILE
        | libc::O_NDELAY
        | libc::O_NOATIME
        | libc::O_NOCTTY
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | libc::O_PATH
        | libc::O_RDONLY
        | libc::O_RDWR
        | libc::O_SYNC
        | libc::O_TMPFILE
        | libc::O_TRUNC
        | libc::O_WRONLY;

    if (oflags.bits() & !ALLOWED_FLAGS) != 0 {
        debug!(
            "{:x} contains unsupported bits. Allowed bits: {ALLOWED_FLAGS:x}",
            oflags.bits()
        );
        return Err(SyscallError::Errno(Errno::EINVAL));
    }
    let resolution_flag = if oflags.contains(nix::fcntl::OFlag::O_NOFOLLOW) {
        libc::AT_SYMLINK_NOFOLLOW
    } else {
        0
    };

    let fd = match open_existing_path::<_, Ugid>(
        &req,
        policy,
        resolution_flag,
        dirfd,
        pathname_ptr,
        oflags,
        mode,
        target_tty,
    ) {
        Err(SyscallError::Errno(Errno::ENOENT)) if oflags.contains(nix::fcntl::OFlag::O_CREAT) => {
            match create_path::<_, Ugid>(&req, policy, dirfd, pathname_ptr, oflags, mode) {
                // If the file is created by another process after open_existing_path_at
                // returned ENOENT, we try opening it again.
                Err(SyscallError::Errno(Errno::EEXIST)) => open_existing_path::<_, Ugid>(
                    &req,
                    policy,
                    resolution_flag,
                    dirfd,
                    pathname_ptr,
                    oflags,
                    mode,
                    target_tty,
                ),
                other => other,
            }
        }
        other => other,
    }?;

    Ok(fd)
}

fn open_existing_path<C: SeccompContext, Ugid: UidGidRAII>(
    req: &C,
    policy: &impl Policy,
    resolution_flag: i32,
    dirfd: u64,
    pathname_ptr: u64,
    mut oflags: nix::fcntl::OFlag,
    mode: nix::sys::stat::Mode,
    target_tty: Option<BorrowedFd<'_>>,
) -> Result<OwnedFd, SyscallError> {
    let path = resolve_path_at_with_flags(req, dirfd, pathname_ptr, resolution_flag as u64);

    let path = path.with_context(|| format!("Failed to resolve path"))?;

    let required_permission = if oflags.intersects(
        nix::fcntl::OFlag::O_RDWR | nix::fcntl::OFlag::O_WRONLY | nix::fcntl::OFlag::O_TRUNC,
    ) || oflags.contains(nix::fcntl::OFlag::O_TMPFILE)
    // O_TMPFILE is a compound bits including O_DIRECTORY
    {
        Permissions::WRITE
    } else {
        Permissions::READ
    };

    if !policy.allows_path(&path, required_permission) {
        return Err(SyscallError::Errno(Errno::EPERM));
    }

    let _ugid_guard = Ugid::set_eid_of(req.pid())?;
    req.validate()?;

    // Here we want to open the file pointed by the magic link
    oflags &= !OFlag::O_NOFOLLOW;
    let fd = if target_tty.is_some()
        && path
            .destination()
            .is_ok_and(|destination| destination == Path::new("/dev/tty"))
    {
        // TODO: This also redirects an O_PATH descriptor for /dev/tty that was
        // received from another process, while a separate 5:0 device node made
        // outside the sandbox is not recognized. Both cases are very rare.
        let target_tty = target_tty.expect("target_tty was checked above");
        let target_tty_path = PathBuf::from(format!("/proc/self/fd/{}", target_tty.as_raw_fd()));
        nix::fcntl::openat(None, target_tty_path.as_path(), oflags, mode)?
    } else {
        nix::fcntl::openat(None, path.path(), oflags, mode)?
    };

    // SAFETY: fd is obtained from a successful nix::fcntl::openat call
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };

    Ok(fd)
}

fn create_path<C: SeccompContext, Ugid: UidGidRAII>(
    req: &C,
    policy: &impl Policy,
    dirfd: u64,
    pathname_ptr: u64,
    oflags: nix::fcntl::OFlag,
    mode: nix::sys::stat::Mode,
) -> Result<OwnedFd, SyscallError> {
    let (new_parent, name) = resolve_parent_at_for_create(req, dirfd, pathname_ptr)
        .with_context(|| "Failed to resolve parent path for creating a file")?;

    if !policy.allows_path(&new_parent, Permissions::WRITE) {
        debug!("Creating a file for {name:?} for {new_parent:?} is not permitted by the ruleset");
        return Err(SyscallError::Errno(Errno::EPERM));
    }

    let _ugid_guard = Ugid::set_eid_of(req.pid())?;
    req.validate()?;

    let fd = nix::fcntl::openat(
        Some(new_parent.fd().as_raw_fd()),
        name.as_c_str(),
        oflags | nix::fcntl::OFlag::O_CREAT | nix::fcntl::OFlag::O_EXCL,
        mode,
    )?;

    // SAFETY: fd is obtained from a successful nix::fcntl::openat call
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };

    Ok(fd)
}

fn handle_rename<C: SeccompContext, Ugid: UidGidRAII>(
    req: C,
    policy: &impl Policy,
    olddirfd: u64,
    oldpath_ptr: u64,
    newdirfd: u64,
    newpath_ptr: u64,
) -> SysResult<NotifiedSyscallResult> {
    let old_target = resolve_path_at_with_flags(
        &req,
        olddirfd,
        oldpath_ptr,
        libc::AT_SYMLINK_NOFOLLOW as u64,
    )?;

    let (old_parent, old_name) = old_target.parent()?;
    if !policy.allows_path(&old_parent, Permissions::WRITE) {
        return Err(SyscallError::Errno(Errno::EPERM));
    }

    let (new_parent, new_basename_cstring) = resolve_parent_at(&req, newdirfd, newpath_ptr)?;

    if !policy.allows_path(&new_parent, Permissions::WRITE) {
        return Err(SyscallError::Errno(Errno::EPERM));
    }

    if !policy.left_allows_right_permissions(&old_target, &new_parent) {
        return Err(SyscallError::Errno(Errno::EXDEV));
    }

    let _ugid_guard = Ugid::set_eid_of(req.pid())?;
    req.validate()?;

    // SAFETY: `old_name` and `new_basename_cstring` are valid pointers to valid CStrings.
    syscall_wrap(unsafe {
        libc::syscall(
            libc::SYS_renameat,
            old_parent.fd().as_raw_fd(),
            old_name.as_ptr(),
            new_parent.fd().as_raw_fd(),
            new_basename_cstring.as_ptr(),
        )
    })
}

/// Helper to convert a syscall return value to Result
fn syscall_wrap(ret: c_long) -> SysResult<NotifiedSyscallResult> {
    if ret >= 0 {
        Ok(NotifiedSyscallResult::Int(ret as i64))
    } else {
        Err(SyscallError::Errno(Errno::last()))
    }
}

/// Test if the given `falg` contains all bits of `bits`
fn contains_all_bits<I>(flag: I, bits: I) -> bool
where
    I: std::ops::BitAnd<Output = I> + Eq + Copy,
{
    (flag & bits) == bits
}

/// Test if the given `falg` contains all bits of `bits`
fn contains_any_bits<I>(flag: I, bits: I) -> bool
where
    I: std::ops::BitAnd<Output = I> + std::ops::Not<Output = I> + Eq + Copy,
{
    (flag & bits) != (flag & !flag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Rule, RuleSet};
    use crate::sys_util::CurrentDirectoryGuard;
    use core::panic;
    use nix::errno::Errno;
    use nix::unistd::{Gid, getgid, getgroups};
    use std::cell::RefCell;
    use std::ffi::CString;
    use std::fs::{self, File};
    use std::io::Write;
    use std::mem::MaybeUninit;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
    use std::path::Path;
    use tempfile::{NamedTempFile, tempdir};

    fn handle_path_syscall<C: SeccompContext, Ugid: UidGidRAII>(
        req: C,
        policy: &impl Policy,
    ) -> SysResult<NotifiedSyscallResult> {
        handle_path_syscall_with_exec::<C, Ugid>(req, policy, None, None)
    }

    #[derive(Debug, Clone)]
    struct FakeSeccompReq {
        pid: u32,
        tgid: u32,
        args: Vec<u64>,
        syscall_nr: i32,
        validate_ok: bool,
    }

    trait FakeSeccompArg {
        fn as_u64(&self) -> u64;
    }

    macro_rules! impl_by_as_u64 {
        ($($t:ty),*) => {
            $(
                impl FakeSeccompArg for $t {
                    fn as_u64(&self) -> u64 {
                        *self as u64
                    }
                }
            )*
        };
    }

    impl_by_as_u64!(u64, u32, i32, usize);

    impl<T> FakeSeccompArg for *const T {
        fn as_u64(&self) -> u64 {
            *self as u64
        }
    }

    impl<T> FakeSeccompArg for *mut T {
        fn as_u64(&self) -> u64 {
            *self as u64
        }
    }

    impl FakeSeccompReq {
        fn new(syscall_nr: i32) -> Self {
            Self {
                pid: nix::unistd::getpid().as_raw() as u32,
                tgid: nix::unistd::getpid().as_raw() as u32,
                syscall_nr,
                args: vec![],
                validate_ok: true,
            }
        }

        fn push_arg<T: FakeSeccompArg>(&mut self, value: T) -> &mut Self {
            self.args.push(value.as_u64());
            self
        }

        fn set_target(&mut self, pid: u32, tgid: u32) -> &mut Self {
            self.pid = pid;
            self.tgid = tgid;
            self
        }

        fn deny_validation(&mut self) -> &mut Self {
            self.validate_ok = false;
            self
        }
    }

    impl SeccompContext for &FakeSeccompReq {
        fn nr(&self) -> u32 {
            self.syscall_nr as u32
        }
        fn arg(&self, index: usize) -> u64 {
            self.args[index]
        }
        fn pid(&self) -> u32 {
            self.pid
        }
        fn tgid(&self) -> u32 {
            self.tgid
        }
        fn validate(&self) -> SysResult<()> {
            if self.validate_ok {
                Ok(())
            } else {
                Err(SyscallError::Errno(Errno::EPERM))
            }
        }
    }

    struct FakeUgidSetter {
        eid_called: bool,
        rid_called: bool,
    }

    thread_local! {
        static UGID_SETTER_INSTANCE: RefCell<FakeUgidSetter> = RefCell::new(
            FakeUgidSetter {
                eid_called: false,
                rid_called: false,
            }
        );
    }

    impl FakeUgidSetter {
        fn clear() {
            UGID_SETTER_INSTANCE.with(|s| {
                let mut s = s.borrow_mut();
                s.eid_called = false;
                s.rid_called = false;
            });
        }
        fn assert_eid_called() {
            UGID_SETTER_INSTANCE.with(|s| {
                let s = s.borrow();
                assert!(s.eid_called);
                assert!(!s.rid_called);
            });
        }
        fn assert_rid_called() {
            UGID_SETTER_INSTANCE.with(|s| {
                let s = s.borrow();
                assert!(!s.eid_called);
                assert!(s.rid_called);
            });
        }
    }

    impl UidGidRAII for FakeUgidSetter {
        fn set_eid_of(_pid: u32) -> SysResult<Self> {
            UGID_SETTER_INSTANCE.with(|s| {
                let mut s = s.borrow_mut();
                s.eid_called = true;
            });
            // instance being returned is just a fake to satisfy the type system
            Ok(FakeUgidSetter {
                eid_called: true,
                rid_called: false,
            })
        }

        fn set_rid_of(_pid: u32) -> SysResult<Self> {
            UGID_SETTER_INSTANCE.with(|s| {
                let mut s = s.borrow_mut();
                s.rid_called = true;
            });
            // instance being returned is just a fake to satisfy the type system
            Ok(FakeUgidSetter {
                eid_called: false,
                rid_called: true,
            })
        }
    }

    fn expect_eid_guard(req: &FakeSeccompReq, ruleset: &RuleSet) {
        FakeUgidSetter::clear();
        assert!(handle_path_syscall::<_, FakeUgidSetter>(req, ruleset).is_ok());
        FakeUgidSetter::assert_eid_called();
    }

    fn expect_rid_guard(req: &FakeSeccompReq, ruleset: &RuleSet) {
        FakeUgidSetter::clear();
        assert!(handle_path_syscall::<_, FakeUgidSetter>(req, ruleset).is_ok());
        FakeUgidSetter::assert_rid_called();
    }

    fn allow_ruleset(paths: Vec<&Path>, perms: Permissions) -> RuleSet {
        let rules = paths
            .into_iter()
            .map(|path| Rule::Allow(perms, fs::canonicalize(path).unwrap()))
            .collect();
        RuleSet { rules }
    }

    #[test]
    fn executable_file_mode_requires_regular_file_and_execute_bit() {
        for execute_bit in [libc::S_IXUSR, libc::S_IXGRP, libc::S_IXOTH] {
            assert!(is_executable_file_mode(libc::S_IFREG | execute_bit));
        }
        assert!(!is_executable_file_mode(libc::S_IFREG | 0o644));
        assert!(!is_executable_file_mode(libc::S_IFDIR | 0o111));
    }

    fn alternative_gid_from(gid: u32) -> Gid {
        getgroups()
            .expect("getgroups failed")
            .into_iter()
            .find(|g| g.as_raw() != gid)
            .expect("no alternative supplementary group")
    }

    /// Get a group ID different from the current one of the given path
    /// which the current user can set without being root.
    fn alternative_gid(path: &Path) -> Gid {
        alternative_gid_from(fs::metadata(path).unwrap().gid())
    }

    /// Get a group ID different from the current one of the given path
    /// which the current user can set without being root.
    fn alternative_symlink_gid(path: &Path) -> Gid {
        alternative_gid_from(fs::symlink_metadata(path).unwrap().gid())
    }

    #[test]
    fn utime_allowed_path_updates_times() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let times = libc::utimbuf {
            actime: 1234,
            modtime: 5678,
        };

        let mut req = FakeSeccompReq::new(libc::SYS_utime as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(&times as *const libc::utimbuf);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(metadata.atime(), times.actime);
        assert_eq!(metadata.mtime(), times.modtime);

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn rename_allowed() {
        let dir = tempdir().unwrap();
        let old_path = dir.path().join("old");
        File::create(&old_path).unwrap();
        let new_path = dir.path().join("new");

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let old_cstr = CString::new(old_path.as_os_str().as_bytes()).unwrap();
        let new_cstr = CString::new(new_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_rename as i32);
        req.push_arg(old_cstr.as_ptr()).push_arg(new_cstr.as_ptr());

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        assert!(!old_path.exists());
        assert!(new_path.exists());
    }

    #[test]
    fn rename_to_dir_slash_fails_on_file() {
        // rename("file", "dir/") should fail if source is file
        let dir = tempdir().unwrap();
        let old_path = dir.path().join("old_file");
        File::create(&old_path).unwrap();
        // Construct "new_dir/"
        let new_path_str = dir.path().join("new_dir/").to_string_lossy().to_string();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let old_cstr = CString::new(old_path.as_os_str().as_bytes()).unwrap();
        let new_cstr = CString::new(new_path_str.as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_rename as i32);
        req.push_arg(old_cstr.as_ptr()).push_arg(new_cstr.as_ptr());

        // Expect ENOTDIR because we are renaming a file to a path ending in /
        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::ENOTDIR),
            other => panic!("expected ENOTDIR, got {:?}", other),
        }
    }

    #[test]
    fn rename_dir_to_dir_slash_succeeds() {
        // rename("dir", "new_dir/") should succeed
        let dir = tempdir().unwrap();
        let old_path = dir.path().join("old_dir");
        fs::create_dir(&old_path).unwrap();
        let new_path = dir.path().join("new_dir");
        let new_path_slash = dir.path().join("new_dir/").to_string_lossy().to_string();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let old_cstr = CString::new(old_path.as_os_str().as_bytes()).unwrap();
        let new_cstr = CString::new(new_path_slash.as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_rename as i32);
        req.push_arg(old_cstr.as_ptr()).push_arg(new_cstr.as_ptr());

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        assert!(!old_path.exists());
        assert!(new_path.exists());
        assert!(new_path.is_dir());
    }

    #[test]
    fn rename_ugid_set() {
        let dir = tempdir().unwrap();
        let old_path = dir.path().join("old2");
        File::create(&old_path).unwrap();
        let new_path = dir.path().join("new2");

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let old_cstr = CString::new(old_path.as_os_str().as_bytes()).unwrap();
        let new_cstr = CString::new(new_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_rename as i32);
        req.push_arg(old_cstr.as_ptr()).push_arg(new_cstr.as_ptr());

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn rename_denied_by_rule() {
        let dir = tempdir().unwrap();
        let old_path = dir.path().join("old3");
        File::create(&old_path).unwrap();
        let new_path = dir.path().join("new3");

        let ruleset = RuleSet::default();
        let old_cstr = CString::new(old_path.as_os_str().as_bytes()).unwrap();
        let new_cstr = CString::new(new_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_rename as i32);
        req.push_arg(old_cstr.as_ptr()).push_arg(new_cstr.as_ptr());

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn rename_invalid_notification() {
        let dir = tempdir().unwrap();
        let old_path = dir.path().join("old4");
        File::create(&old_path).unwrap();
        let new_path = dir.path().join("new4");

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let old_cstr = CString::new(old_path.as_os_str().as_bytes()).unwrap();
        let new_cstr = CString::new(new_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_rename as i32);
        req.push_arg(old_cstr.as_ptr())
            .push_arg(new_cstr.as_ptr())
            .deny_validation();

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn renameat_allowed() {
        let dir = tempdir().unwrap();
        let old_path = dir.path().join("old_at");
        File::create(&old_path).unwrap();
        let new_path = dir.path().join("new_at");

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let old_cstr = CString::new("old_at").unwrap();
        let new_cstr = CString::new("new_at").unwrap();
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();

        let mut req = FakeSeccompReq::new(libc::SYS_renameat as i32);
        req.push_arg(dirfd)
            .push_arg(old_cstr.as_ptr())
            .push_arg(dirfd)
            .push_arg(new_cstr.as_ptr());

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        assert!(!old_path.exists());
        assert!(new_path.exists());
    }

    #[test]
    fn utime_allowed_path_ugid_set() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let times = libc::utimbuf {
            actime: 1234,
            modtime: 5678,
        };

        let mut req = FakeSeccompReq::new(libc::SYS_utime as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(&times as *const libc::utimbuf);

        FakeUgidSetter::clear();
        assert!(handle_path_syscall::<_, FakeUgidSetter>(&req, &ruleset).is_ok());
        FakeUgidSetter::assert_eid_called();
    }

    #[test]
    fn utimes_allowed_path_updates_times() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let times = [
            libc::timeval {
                tv_sec: 1357,
                tv_usec: 246_800,
            },
            libc::timeval {
                tv_sec: 2468,
                tv_usec: 135_900,
            },
        ];

        let mut req = FakeSeccompReq::new(libc::SYS_utimes as i32);
        req.push_arg(path_cstr.as_ptr()).push_arg(times.as_ptr());
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(metadata.atime(), times[0].tv_sec);
        assert_eq!(metadata.atime_nsec(), (times[0].tv_usec as i64) * 1000);
        assert_eq!(metadata.mtime(), times[1].tv_sec);
        assert_eq!(metadata.mtime_nsec(), (times[1].tv_usec as i64) * 1000);

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn utimes_allowed_path_ugid_set() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let times = [
            libc::timeval {
                tv_sec: 1,
                tv_usec: 2,
            },
            libc::timeval {
                tv_sec: 3,
                tv_usec: 4,
            },
        ];

        let mut req = FakeSeccompReq::new(libc::SYS_utimes as i32);
        req.push_arg(path_cstr.as_ptr()).push_arg(times.as_ptr());

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn futimesat_relative_path_updates_times() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();

        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("file").unwrap();
        let times = [
            libc::timeval {
                tv_sec: 3141,
                tv_usec: 592_000,
            },
            libc::timeval {
                tv_sec: 2718,
                tv_usec: 281_000,
            },
        ];

        let mut req = FakeSeccompReq::new(libc::SYS_futimesat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(times.as_ptr());
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let metadata = fs::metadata(&file_path).unwrap();
        assert_eq!(metadata.atime(), times[0].tv_sec);
        assert_eq!(metadata.atime_nsec(), (times[0].tv_usec as i64) * 1000);
        assert_eq!(metadata.mtime(), times[1].tv_sec);
        assert_eq!(metadata.mtime_nsec(), (times[1].tv_usec as i64) * 1000);

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn futimesat_allowed_path_ugid_set() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();

        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("file").unwrap();
        let times = [
            libc::timeval {
                tv_sec: 10,
                tv_usec: 20,
            },
            libc::timeval {
                tv_sec: 30,
                tv_usec: 40,
            },
        ];

        let mut req = FakeSeccompReq::new(libc::SYS_futimesat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(times.as_ptr());

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn futimesat_absolute_path_updates_times() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("abs-file");
        File::create(&file_path).unwrap();

        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(file_path.as_os_str().as_bytes()).unwrap();
        let times = [
            libc::timeval {
                tv_sec: 9001,
                tv_usec: 123_000,
            },
            libc::timeval {
                tv_sec: 42,
                tv_usec: 987_000,
            },
        ];

        let mut req = FakeSeccompReq::new(libc::SYS_futimesat as i32);
        req.push_arg(libc::AT_FDCWD)
            .push_arg(path_cstr.as_ptr())
            .push_arg(times.as_ptr());
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let metadata = fs::metadata(&file_path).unwrap();
        assert_eq!(metadata.atime(), times[0].tv_sec);
        assert_eq!(metadata.atime_nsec(), (times[0].tv_usec as i64) * 1000);
        assert_eq!(metadata.mtime(), times[1].tv_sec);
        assert_eq!(metadata.mtime_nsec(), (times[1].tv_usec as i64) * 1000);

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn utimensat_relative_path_updates_times() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();

        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("file").unwrap();
        let times = [
            libc::timespec {
                tv_sec: 1111,
                tv_nsec: 222_333_444,
            },
            libc::timespec {
                tv_sec: 5555,
                tv_nsec: 666_777_888,
            },
        ];

        let mut req = FakeSeccompReq::new(libc::SYS_utimensat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(times.as_ptr())
            .push_arg(0);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let metadata = fs::metadata(&file_path).unwrap();
        assert_eq!(metadata.atime(), times[0].tv_sec);
        assert_eq!(metadata.atime_nsec(), times[0].tv_nsec);
        assert_eq!(metadata.mtime(), times[1].tv_sec);
        assert_eq!(metadata.mtime_nsec(), times[1].tv_nsec);

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn utimensat_relative_path_ugid_set() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();

        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("file").unwrap();
        let times = [
            libc::timespec {
                tv_sec: 41,
                tv_nsec: 52,
            },
            libc::timespec {
                tv_sec: 63,
                tv_nsec: 74,
            },
        ];

        let mut req = FakeSeccompReq::new(libc::SYS_utimensat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(times.as_ptr())
            .push_arg(0);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn utimensat_absolute_path_updates_times() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("abs-file");
        File::create(&file_path).unwrap();

        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(file_path.as_os_str().as_bytes()).unwrap();
        let times = [
            libc::timespec {
                tv_sec: 2222,
                tv_nsec: 333_444_555,
            },
            libc::timespec {
                tv_sec: 7777,
                tv_nsec: 888_999_111,
            },
        ];

        let mut req = FakeSeccompReq::new(libc::SYS_utimensat as i32);
        req.push_arg(libc::AT_FDCWD)
            .push_arg(path_cstr.as_ptr())
            .push_arg(times.as_ptr())
            .push_arg(0);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let metadata = fs::metadata(&file_path).unwrap();
        assert_eq!(metadata.atime(), times[0].tv_sec);
        assert_eq!(metadata.atime_nsec(), times[0].tv_nsec);
        assert_eq!(metadata.mtime(), times[1].tv_sec);
        assert_eq!(metadata.mtime_nsec(), times[1].tv_nsec);

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn utimensat_empty_path_updates_times() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();

        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let empty = CString::new("").unwrap();
        let times = [
            libc::timespec {
                tv_sec: 2468,
                tv_nsec: 135_790_246,
            },
            libc::timespec {
                tv_sec: 1357,
                tv_nsec: 802_468_135,
            },
        ];

        let mut req = FakeSeccompReq::new(libc::SYS_utimensat as i32);
        req.push_arg(tmp.as_file().as_raw_fd())
            .push_arg(empty.as_ptr())
            .push_arg(times.as_ptr())
            .push_arg(libc::AT_EMPTY_PATH);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(metadata.atime(), times[0].tv_sec);
        assert_eq!(metadata.atime_nsec(), times[0].tv_nsec);
        assert_eq!(metadata.mtime(), times[1].tv_sec);
        assert_eq!(metadata.mtime_nsec(), times[1].tv_nsec);

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn utimensat_empty_path_ugid_set() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let empty = CString::new("").unwrap();
        let times = [
            libc::timespec {
                tv_sec: 246,
                tv_nsec: 357,
            },
            libc::timespec {
                tv_sec: 468,
                tv_nsec: 579,
            },
        ];

        let mut req = FakeSeccompReq::new(libc::SYS_utimensat as i32);
        req.push_arg(tmp.as_file().as_raw_fd())
            .push_arg(empty.as_ptr())
            .push_arg(times.as_ptr())
            .push_arg(libc::AT_EMPTY_PATH);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn utimensat_symlink_nofollow_updates_link() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target");
        File::create(&target_path).unwrap();
        let link_path = dir.path().join("link");
        symlink(&target_path, &link_path).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("link").unwrap();
        let times = [
            libc::timespec {
                tv_sec: 9090,
                tv_nsec: 101_112_131,
            },
            libc::timespec {
                tv_sec: 8080,
                tv_nsec: 414_151_617,
            },
        ];

        let target_meta_before = fs::metadata(&target_path).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_utimensat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(times.as_ptr())
            .push_arg(libc::AT_SYMLINK_NOFOLLOW);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let link_meta = fs::symlink_metadata(&link_path).unwrap();
        assert_eq!(link_meta.atime(), times[0].tv_sec);
        assert_eq!(link_meta.atime_nsec(), times[0].tv_nsec);
        assert_eq!(link_meta.mtime(), times[1].tv_sec);
        assert_eq!(link_meta.mtime_nsec(), times[1].tv_nsec);

        let target_meta_after = fs::metadata(&target_path).unwrap();
        assert_eq!(target_meta_after.atime(), target_meta_before.atime());
        assert_eq!(
            target_meta_after.atime_nsec(),
            target_meta_before.atime_nsec()
        );
        assert_eq!(target_meta_after.mtime(), target_meta_before.mtime());
        assert_eq!(
            target_meta_after.mtime_nsec(),
            target_meta_before.mtime_nsec()
        );

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn utimensat_symlink_nofollow_ugid_set() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target");
        File::create(&target_path).unwrap();
        let link_path = dir.path().join("link");
        symlink(&target_path, &link_path).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("link").unwrap();
        let times = [
            libc::timespec {
                tv_sec: 780,
                tv_nsec: 891,
            },
            libc::timespec {
                tv_sec: 912,
                tv_nsec: 1023,
            },
        ];

        let mut req = FakeSeccompReq::new(libc::SYS_utimensat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(times.as_ptr())
            .push_arg(libc::AT_SYMLINK_NOFOLLOW);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn utimensat_null_pathname_updates_times() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();

        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let times = [
            libc::timespec {
                tv_sec: 777,
                tv_nsec: 888_999_000,
            },
            libc::timespec {
                tv_sec: 123,
                tv_nsec: 456_789_012,
            },
        ];

        let mut req = FakeSeccompReq::new(libc::SYS_utimensat as i32);
        req.push_arg(tmp.as_file().as_raw_fd())
            .push_arg(0) // NULL pointer for pathname
            .push_arg(times.as_ptr())
            .push_arg(0);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(metadata.atime(), times[0].tv_sec);
        assert_eq!(metadata.atime_nsec(), times[0].tv_nsec);
        assert_eq!(metadata.mtime(), times[1].tv_sec);
        assert_eq!(metadata.mtime_nsec(), times[1].tv_nsec);

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn utimensat_null_pathname_ugid_set() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let times = [
            libc::timespec {
                tv_sec: 1111,
                tv_nsec: 1212,
            },
            libc::timespec {
                tv_sec: 1313,
                tv_nsec: 1414,
            },
        ];

        let mut req = FakeSeccompReq::new(libc::SYS_utimensat as i32);
        req.push_arg(tmp.as_file().as_raw_fd())
            .push_arg(0)
            .push_arg(times.as_ptr())
            .push_arg(0);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn chmod_allowed_path_updates_mode() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let new_mode = 0o640;
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_chmod as i32);
        req.push_arg(path_cstr.as_ptr()).push_arg(new_mode);
        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(0)) => {
                let metadata = fs::metadata(&path).unwrap();
                assert_eq!(metadata.permissions().mode() & 0o777, new_mode);
            }
            Err(SyscallError::Errno(e)) => {
                panic!("unexpected errno: {}", e);
            }
            other => panic!("unexpected result: {:?}", other),
        }
    }

    #[test]
    fn chmod_allowed_path_ugid_set() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_chmod as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(0o640 as libc::mode_t);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn chmod_denied_path_returns_eperm() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_chmod as i32);
        req.push_arg(path_cstr.as_ptr()).push_arg(0o640);
        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn chmod_invalid_notification_returns_eperm() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);

        let mut req = FakeSeccompReq::new(libc::SYS_chmod as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(0o640)
            .deny_validation();
        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn chown_allowed_path_updates_group() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();

        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let new_gid = alternative_gid(path.as_path());
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_chown as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(u64::MAX)
            .push_arg(new_gid.as_raw());

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(0)) => {
                let metadata = fs::metadata(&path).unwrap();
                assert_eq!(metadata.gid(), new_gid.as_raw());
            }
            other => panic!("unexpected result: {:?}", other),
        }
    }

    #[test]
    fn chown_allowed_path_ugid_set() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_chown as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(u64::MAX)
            .push_arg(getgid().as_raw() as u64);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn chown_denied_path_returns_eperm() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_chown as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(u64::MAX)
            .push_arg(getgid().as_raw());

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn chown_invalid_owner_returns_einval() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);

        let invalid_uid = libc::uid_t::MAX as u64 + 1;
        let mut req = FakeSeccompReq::new(libc::SYS_chown as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(invalid_uid)
            .push_arg(getgid().as_raw());

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EINVAL),
            other => panic!("expected EINVAL, got {:?}", other),
        }
    }

    #[test]
    fn lchown_symlink_does_not_touch_target() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target");
        let link_path = dir.path().join("link");
        File::create(&target_path).unwrap();
        symlink(&target_path, &link_path).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let link_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();
        let target_gid_before = fs::metadata(&target_path).unwrap().gid();
        let gid = alternative_symlink_gid(&link_path);

        let mut req = FakeSeccompReq::new(libc::SYS_lchown as i32);
        req.push_arg(link_cstr.as_ptr())
            .push_arg(u64::MAX)
            .push_arg(gid.as_raw());

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(0)) => {
                let symlink_gid_after = fs::symlink_metadata(&link_path).unwrap().gid();
                assert_eq!(symlink_gid_after, gid.as_raw());
                let target_gid_after = fs::metadata(&target_path).unwrap().gid();
                assert_eq!(target_gid_after, target_gid_before);
            }
            other => panic!("unexpected result: {:?}", other),
        }
    }

    #[test]
    fn lchown_allowed_path_ugid_set() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target");
        let link_path = dir.path().join("link");
        File::create(&target_path).unwrap();
        symlink(&target_path, &link_path).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let link_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_lchown as i32);
        req.push_arg(link_cstr.as_ptr())
            .push_arg(u64::MAX)
            .push_arg(getgid().as_raw() as u64);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn lchown_denied_returns_eperm() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target");
        let link_path = dir.path().join("link");
        File::create(&target_path).unwrap();
        symlink(&target_path, &link_path).unwrap();
        let link_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_lchown as i32);
        req.push_arg(link_cstr.as_ptr())
            .push_arg(u64::MAX)
            .push_arg(getgid().as_raw());

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn fchownat_relative_path_updates_group() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();

        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("file").unwrap();
        let gid = alternative_gid(file_path.as_path());

        let mut req = FakeSeccompReq::new(libc::SYS_fchownat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(u64::MAX)
            .push_arg(gid.as_raw())
            .push_arg(0u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(0)) => {
                let metadata = fs::metadata(&file_path).unwrap();
                assert_eq!(metadata.gid(), gid.as_raw());
            }
            other => panic!("unexpected result: {:?}", other),
        }
    }

    #[test]
    fn fchownat_allowed_path_ugid_set() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();

        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("file").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_fchownat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(u64::MAX)
            .push_arg(getgid().as_raw() as u64)
            .push_arg(0);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn fchownat_empty_path_uses_dirfd() {
        let tmp = NamedTempFile::new().unwrap();
        let file_path = tmp.path().to_path_buf();
        let file = tmp.reopen().unwrap();
        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let empty = CString::new("").unwrap();
        let gid = alternative_gid(file_path.as_path());

        let mut req = FakeSeccompReq::new(libc::SYS_fchownat as i32);
        req.push_arg(file.as_raw_fd())
            .push_arg(empty.as_ptr())
            .push_arg(u64::MAX)
            .push_arg(gid.as_raw())
            .push_arg(libc::AT_EMPTY_PATH);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(0)) => {}
            other => panic!("unexpected result: {:?}", other),
        }
    }

    #[test]
    fn fchownat_denied_returns_eperm() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_fchownat as i32);
        req.push_arg(libc::AT_FDCWD)
            .push_arg(cstr.as_ptr())
            .push_arg(u64::MAX)
            .push_arg(getgid().as_raw())
            .push_arg(0u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn fchownat_invalid_flags_returns_eopnotsupp() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let cstr = CString::new(path.as_os_str().as_bytes()).unwrap();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);

        let mut req = FakeSeccompReq::new(libc::SYS_fchownat as i32);
        req.push_arg(libc::AT_FDCWD)
            .push_arg(cstr.as_ptr())
            .push_arg(u64::MAX)
            .push_arg(getgid().as_raw())
            .push_arg(libc::AT_REMOVEDIR | libc::AT_SYMLINK_NOFOLLOW);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EOPNOTSUPP),
            other => panic!("expected EOPNOTSUPP, got {:?}", other),
        }
    }

    #[test]
    fn fchmodat_relative_path_updates_mode() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).unwrap();

        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let new_mode = 0o660;
        let rel_cstr = CString::new("file").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_fchmodat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(new_mode)
            .push_arg(0u64);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let metadata = fs::metadata(&file_path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, new_mode);
    }

    #[test]
    fn fchmodat_allowed_path_ugid_set() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();
        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("file").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_fchmodat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(0o640 as libc::mode_t)
            .push_arg(0);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn fchmodat_absolute_path_updates_mode() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("abs-file");
        File::create(&file_path).unwrap();
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o644)).unwrap();

        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let new_mode = 0o640;
        let abs_cstr = CString::new(file_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_fchmodat as i32);
        req.push_arg(libc::AT_FDCWD)
            .push_arg(abs_cstr.as_ptr())
            .push_arg(new_mode)
            .push_arg(0u64);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let metadata = fs::metadata(&file_path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, new_mode);
    }

    #[test]
    fn fchmodat_invalid_notification_returns_eperm() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);

        let mut req = FakeSeccompReq::new(libc::SYS_fchmodat as i32);
        req.push_arg(libc::AT_FDCWD)
            .push_arg(path_cstr.as_ptr())
            .push_arg(0o640)
            .push_arg(0u64)
            .deny_validation();

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn fchmodat2_relative_path_updates_mode() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).unwrap();

        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let new_mode = 0o660;
        let rel_cstr = CString::new("file").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_fchmodat2 as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(new_mode)
            .push_arg(0u64);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let metadata = fs::metadata(&file_path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, new_mode);

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn fchmodat2_allowed_path_ugid_set() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();
        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("file").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_fchmodat2 as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(0o640 as libc::mode_t)
            .push_arg(0);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn fchmodat2_absolute_path_updates_mode() {
        let _ = env_logger::builder().is_test(true).try_init();
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("abs-file");
        File::create(&file_path).unwrap();
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).unwrap();

        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let new_mode = 0o640;
        let abs_cstr = CString::new(file_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_fchmodat2 as i32);
        req.push_arg(libc::AT_FDCWD)
            .push_arg(abs_cstr.as_ptr())
            .push_arg(new_mode)
            .push_arg(0u64);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let metadata = fs::metadata(&file_path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, new_mode);

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn fchmodat2_invalid_notification_returns_eperm() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);

        let mut req = FakeSeccompReq::new(libc::SYS_fchmodat2 as i32);
        req.push_arg(libc::AT_FDCWD)
            .push_arg(path_cstr.as_ptr())
            .push_arg(0o640)
            .push_arg(0u64)
            .deny_validation();

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn fchmodat2_empty_path_updates_file_mode() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let empty = CString::new("").unwrap();
        let new_mode = 0o640;

        let mut req = FakeSeccompReq::new(libc::SYS_fchmodat2 as i32);
        req.push_arg(tmp.as_file().as_raw_fd())
            .push_arg(empty.as_ptr())
            .push_arg(new_mode)
            .push_arg(libc::AT_EMPTY_PATH);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, new_mode);

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn fchmodat2_empty_path_updates_directory_mode() {
        let dir = tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let empty = CString::new("").unwrap();
        let new_mode = 0o750;
        let dir_file = File::open(dir.path()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_fchmodat2 as i32);
        req.push_arg(dir_file.as_raw_fd())
            .push_arg(empty.as_ptr())
            .push_arg(new_mode)
            .push_arg(libc::AT_EMPTY_PATH);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let metadata = fs::metadata(dir.path()).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, new_mode);

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn fchmodat2_empty_path_without_flag_returns_einval() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let empty = CString::new("").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_fchmodat2 as i32);
        req.push_arg(tmp.as_file().as_raw_fd())
            .push_arg(empty.as_ptr())
            .push_arg(0o640)
            .push_arg(0u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EINVAL),
            other => panic!("expected ENOTDIR, got {:?}", other),
        }
    }

    #[test]
    fn fchmodat2_symlink_follow_updates_target() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target");
        let link_path = dir.path().join("link");
        File::create(&target_path).unwrap();
        fs::set_permissions(&target_path, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target_path, &link_path).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("link").unwrap();
        let initial_link_mode = fs::symlink_metadata(&link_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let new_mode = 0o640;

        let mut req = FakeSeccompReq::new(libc::SYS_fchmodat2 as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(new_mode)
            .push_arg(0u64);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let target_mode = fs::metadata(&target_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(target_mode, new_mode);

        let link_mode = fs::symlink_metadata(&link_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(link_mode, initial_link_mode);

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn fchmodat2_symlink_nofollow_updates_link_fails() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target");
        let link_path = dir.path().join("link");
        File::create(&target_path).unwrap();
        fs::set_permissions(&target_path, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target_path, &link_path).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("link").unwrap();
        let new_link_mode = 0o640;

        let mut req = FakeSeccompReq::new(libc::SYS_fchmodat2 as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(new_link_mode)
            .push_arg(libc::AT_SYMLINK_NOFOLLOW);
        // Changing the mode of a symlink is not supported on Linux
        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EOPNOTSUPP),
            other => panic!("expected EOPNOTSUPP, got {:?}", other),
        }

        let deny_rule = RuleSet::default();
        match handle_path_syscall::<_, UgidNoOp>(&req, &deny_rule) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn access_allowed_path_succeeds() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::READ);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_access as i32);
        req.push_arg(path_cstr.as_ptr()).push_arg(libc::F_OK as u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(0)) => {}
            other => panic!("unexpected result: {:?}", other),
        }
    }

    #[test]
    fn access_allowed_path_ugid_set() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::READ);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_access as i32);
        req.push_arg(path_cstr.as_ptr()).push_arg(libc::F_OK as u64);

        expect_rid_guard(&req, &ruleset);
    }

    #[test]
    fn access_denied_returns_eperm() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_access as i32);
        req.push_arg(path_cstr.as_ptr()).push_arg(libc::F_OK as u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn faccessat_relative_path_succeeds() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();

        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::READ);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("file").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_faccessat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(libc::F_OK as u64)
            .push_arg(0u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(0)) => {}
            other => panic!("unexpected result: {:?}", other),
        }
    }

    #[test]
    fn faccessat_allowed_path_ugid_set() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();
        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::READ);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("file").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_faccessat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(libc::F_OK as u64)
            .push_arg(0);

        expect_rid_guard(&req, &ruleset);
    }

    #[test]
    fn faccessat_invalid_flags_returns_eopnotsupp() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();
        let rel_cstr = CString::new("file").unwrap();
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::READ);

        let mut req = FakeSeccompReq::new(libc::SYS_faccessat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(libc::F_OK as u64)
            .push_arg(libc::AT_SYMLINK_NOFOLLOW as u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EOPNOTSUPP),
            other => panic!("expected EOPNOTSUPP, got {:?}", other),
        }
    }

    #[test]
    fn faccessat_absolute_path_succeeds() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::READ);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_faccessat as i32);
        req.push_arg(libc::AT_FDCWD)
            .push_arg(path_cstr.as_ptr())
            .push_arg(libc::F_OK as u64)
            .push_arg(0u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(0)) => {}
            other => panic!("unexpected result: {:?}", other),
        }
    }

    #[test]
    fn faccessat2_relative_path_succeeds() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();

        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::READ);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("file").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_faccessat2 as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(libc::F_OK as u64)
            .push_arg(0u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(0)) => {}
            other => panic!("unexpected result: {:?}", other),
        }
    }

    #[test]
    fn faccessat2_allowed_path_ugid_set() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();
        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::READ);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("file").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_faccessat2 as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(libc::F_OK as u64)
            .push_arg(0);

        expect_rid_guard(&req, &ruleset);
    }

    #[test]
    fn faccessat2_invalid_flags_returns_eopnotsupp() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();
        let rel_cstr = CString::new("file").unwrap();
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::READ);

        let mut req = FakeSeccompReq::new(libc::SYS_faccessat2 as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(libc::F_OK as u64)
            .push_arg(libc::AT_REMOVEDIR as u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EOPNOTSUPP),
            other => panic!("expected EOPNOTSUPP, got {:?}", other),
        }
    }

    #[test]
    fn faccessat2_absolute_path_succeeds() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::READ);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_faccessat2 as i32);
        req.push_arg(libc::AT_FDCWD)
            .push_arg(path_cstr.as_ptr())
            .push_arg(libc::F_OK as u64)
            .push_arg(0u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(0)) => {}
            other => panic!("unexpected result: {:?}", other),
        }
    }

    #[test]
    fn faccessat2_eaccess_flag_returns_eopnotsupp() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();
        let rel_cstr = CString::new("file").unwrap();
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::READ);

        let mut req = FakeSeccompReq::new(libc::SYS_faccessat2 as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(libc::F_OK as u64)
            .push_arg(libc::AT_EACCESS as u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EOPNOTSUPP),
            other => panic!("expected EOPNOTSUPP, got {:?}", other),
        }
    }

    #[test]
    fn access_family_write_permission_suffices() {
        // access family should be allowed only with WRITE permission as well
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut access_req = FakeSeccompReq::new(libc::SYS_access as i32);
        access_req
            .push_arg(path_cstr.as_ptr())
            .push_arg(libc::F_OK as u64);
        handle_path_syscall::<_, UgidNoOp>(&access_req, &ruleset).unwrap();

        let mut faccessat_req = FakeSeccompReq::new(libc::SYS_faccessat as i32);
        faccessat_req
            .push_arg(libc::AT_FDCWD)
            .push_arg(path_cstr.as_ptr())
            .push_arg(libc::F_OK as u64)
            .push_arg(0u64);
        handle_path_syscall::<_, UgidNoOp>(&faccessat_req, &ruleset).unwrap();

        let mut faccessat2_req = FakeSeccompReq::new(libc::SYS_faccessat2 as i32);
        faccessat2_req
            .push_arg(libc::AT_FDCWD)
            .push_arg(path_cstr.as_ptr())
            .push_arg(libc::F_OK as u64)
            .push_arg(0u64);
        handle_path_syscall::<_, UgidNoOp>(&faccessat2_req, &ruleset).unwrap();
    }

    #[test]
    fn truncate_allowed_path_truncates_file() {
        let mut tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        tmp.as_file_mut().write_all(b"truncate test").unwrap();

        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_truncate as i32);
        req.push_arg(path_cstr.as_ptr()).push_arg(5u64);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(metadata.len(), 5);
    }

    #[test]
    fn truncate_allowed_path_ugid_set() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_truncate as i32);
        req.push_arg(path_cstr.as_ptr()).push_arg(0u64);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn truncate_denied_returns_eperm() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_truncate as i32);
        req.push_arg(path_cstr.as_ptr()).push_arg(0u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn setxattr_allowed_path_sets_attribute() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();
        let name_cstr = CString::new("user.cagebox_test").unwrap();
        let value = b"sandbox-value";

        let mut req = FakeSeccompReq::new(libc::SYS_setxattr as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(name_cstr.as_ptr())
            .push_arg(value.as_ptr())
            .push_arg(value.len())
            .push_arg(0);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(0)) => {
                let mut buf = vec![0u8; value.len()];
                // SAFETY: Calling getxattr in tests is safe.
                let ret = unsafe {
                    libc::getxattr(
                        path_cstr.as_ptr(),
                        name_cstr.as_ptr(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                assert_eq!(ret, value.len() as libc::ssize_t);
                assert_eq!(&buf[..ret as usize], value);
            }
            other => panic!("unexpected result: {:?}", other),
        }
    }

    #[test]
    fn setxattr_allowed_path_ugid_set() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();
        let name_cstr = CString::new("user.ugid_guard").unwrap();
        let value = b"ok";

        let mut req = FakeSeccompReq::new(libc::SYS_setxattr as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(name_cstr.as_ptr())
            .push_arg(value.as_ptr())
            .push_arg(value.len())
            .push_arg(0);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn setxattr_denied_returns_eperm() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();
        let name_cstr = CString::new("user.cagebox_test").unwrap();
        let value = b"sandbox-value";

        let mut req = FakeSeccompReq::new(libc::SYS_setxattr as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(name_cstr.as_ptr())
            .push_arg(value.as_ptr())
            .push_arg(value.len())
            .push_arg(0);

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn setxattr_null_name_pointer_returns_efault() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();
        let value = b"sandbox-value";

        let mut req = FakeSeccompReq::new(libc::SYS_setxattr as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(0)
            .push_arg(value.as_ptr())
            .push_arg(value.len())
            .push_arg(0);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EFAULT),
            other => panic!("expected EFAULT, got {:?}", other),
        }
    }

    #[test]
    fn setxattr_null_value_pointer_returns_efault() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();
        let name_cstr = CString::new("user.cagebox_test").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_setxattr as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(name_cstr.as_ptr())
            .push_arg(0) // null pointer
            .push_arg(4)
            .push_arg(0);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EFAULT),
            other => panic!("expected EFAULT, got {:?}", other),
        }
    }

    #[test]
    fn setxattr_exceeds_limit_returns_e2big() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();
        let name_cstr = CString::new("user.cagebox_test").unwrap();
        let mut value = vec![0u8; super::XATTR_SIZE_LIMIT + 1];

        let mut req = FakeSeccompReq::new(libc::SYS_setxattr as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(name_cstr.as_ptr())
            .push_arg(value.as_mut_ptr())
            .push_arg((super::XATTR_SIZE_LIMIT as u64) + 1)
            .push_arg(0);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::E2BIG),
            other => panic!("expected E2BIG, got {:?}", other),
        }
    }

    #[test]
    fn lsetxattr_should_not_be_implemented() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();
        let name_cstr = CString::new("user.cagebox_test").unwrap();
        let value = b"sandbox-value";

        let mut req = FakeSeccompReq::new(libc::SYS_lsetxattr as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(name_cstr.as_ptr())
            .push_arg(value.as_ptr())
            .push_arg(value.len())
            .push_arg(0);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(0)) => {
                panic!("lsetxattr should not be implemented");
            }
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EOPNOTSUPP),
            other => panic!("expected EOPNOTSUPP, got {:?}", other),
        }
    }

    #[test]
    fn stat_allowed_path_writes_metadata() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::READ);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();
        let mut stat_buf = MaybeUninit::<libc::stat>::uninit();

        let mut req = FakeSeccompReq::new(libc::SYS_stat as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(stat_buf.as_mut_ptr() as usize);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        // SAFETY: handle_path_syscall succeeded, so stat_buf is initialized.
        let statbuf = unsafe { stat_buf.assume_init() };
        assert_eq!((statbuf.st_mode as u32) & libc::S_IFMT, libc::S_IFREG);

        // A WRITE permission is also sufficient for stat
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::WRITE);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        // SAFETY: handle_path_syscall succeeded, so stat_buf is initialized.
        let statbuf = unsafe { stat_buf.assume_init() };
        assert_eq!((statbuf.st_mode as u32) & libc::S_IFMT, libc::S_IFREG);
    }

    #[test]
    fn stat_allowed_path_ugid_set() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::READ);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();
        let mut stat_buf = MaybeUninit::<libc::stat>::uninit();

        let mut req = FakeSeccompReq::new(libc::SYS_stat as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(stat_buf.as_mut_ptr() as usize);

        FakeUgidSetter::clear();
        let result = handle_path_syscall::<_, FakeUgidSetter>(&req, &ruleset);
        if let Err(SyscallError::Unexpected(e)) = &result {
            if e.to_string().contains("Permission denied opening") {
                return;
            }
        }
        assert!(result.is_ok());
        FakeUgidSetter::assert_eid_called();
    }

    #[test]
    fn stat_denied_path_returns_eperm() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();
        let mut stat_buf = MaybeUninit::<libc::stat>::uninit();

        let mut req = FakeSeccompReq::new(libc::SYS_stat as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(stat_buf.as_mut_ptr() as usize);

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn stat_null_pointer_returns_efault() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::READ);

        let mut req = FakeSeccompReq::new(libc::SYS_stat as i32);
        req.push_arg(path_cstr.as_ptr()).push_arg(0usize);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EFAULT),
            other => panic!("expected EFAULT, got {:?}", other),
        }
    }

    #[test]
    fn newfstatat_relative_path_writes_metadata() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();

        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::READ);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("file").unwrap();
        let mut stat_buf = MaybeUninit::<libc::stat>::uninit();

        let mut req = FakeSeccompReq::new(libc::SYS_newfstatat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(stat_buf.as_mut_ptr() as usize)
            .push_arg(0u64);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        // SAFETY: handle_path_syscall succeeded, so stat_buf is initialized.
        let statbuf = unsafe { stat_buf.assume_init() };
        assert_eq!((statbuf.st_mode as u32) & libc::S_IFMT, libc::S_IFREG);

        // A WRITE permission is also sufficient for stat
        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        // SAFETY: handle_path_syscall succeeded, so stat_buf is initialized.
        let statbuf = unsafe { stat_buf.assume_init() };
        assert_eq!((statbuf.st_mode as u32) & libc::S_IFMT, libc::S_IFREG);
    }

    #[test]
    fn newfstatat_allowed_path_ugid_set() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        File::create(&file_path).unwrap();
        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::READ);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("file").unwrap();
        let mut stat_buf = MaybeUninit::<libc::stat>::uninit();

        let mut req = FakeSeccompReq::new(libc::SYS_newfstatat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(stat_buf.as_mut_ptr() as usize)
            .push_arg(0);

        FakeUgidSetter::clear();
        let result = handle_path_syscall::<_, FakeUgidSetter>(&req, &ruleset);
        if let Err(SyscallError::Unexpected(e)) = &result {
            if e.to_string().contains("Permission denied opening") {
                return;
            }
        }
        assert!(result.is_ok());
        FakeUgidSetter::assert_eid_called();
    }

    #[test]
    fn newfstatat_absolute_path_writes_metadata() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::READ);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();
        let mut stat_buf = MaybeUninit::<libc::stat>::uninit();

        let mut req = FakeSeccompReq::new(libc::SYS_newfstatat as i32);
        req.push_arg(libc::AT_FDCWD)
            .push_arg(path_cstr.as_ptr())
            .push_arg(stat_buf.as_mut_ptr() as usize)
            .push_arg(0u64);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        // SAFETY: handle_path_syscall succeeded, so stat_buf is initialized.
        let statbuf = unsafe { stat_buf.assume_init() };
        assert_eq!((statbuf.st_mode as u32) & libc::S_IFMT, libc::S_IFREG);
    }

    #[test]
    fn unlink_allowed_path_removes_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("tmp");
        fs::write(&path, b"data").unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_unlink as i32);
        req.push_arg(path_cstr.as_ptr());

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn unlink_allowed_path_requires_parent_not_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("tmp");
        fs::write(&path, b"data").unwrap();
        let ruleset = allow_ruleset(vec![&path], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_unlink as i32);
        req.push_arg(path_cstr.as_ptr());

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
        assert!(path.exists());
    }

    #[test]
    fn unlink_denied_returns_eperm() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("tmp");
        fs::write(&path, b"data").unwrap();
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_unlink as i32);
        req.push_arg(path_cstr.as_ptr());

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
        assert!(path.exists());
    }

    #[test]
    fn unlink_allowed_path_ugid_set() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("tmp");
        fs::write(&path, b"data").unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_unlink as i32);
        req.push_arg(path_cstr.as_ptr());

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn unlink_symlink_does_not_touch_target() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"data").unwrap();
        let link_path = dir.path().join("link");
        symlink(&target, &link_path).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let link_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_unlink as i32);
        req.push_arg(link_cstr.as_ptr());

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(!link_path.exists());
        assert!(target.exists());
    }

    #[test]
    fn unlinkat_relative_path_removes_file() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("tmp");
        fs::write(&file_path, b"data").unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("tmp").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_unlinkat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(0u64);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(!file_path.exists());
    }

    #[test]
    fn unlinkat_absolute_path_removes_file() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("tmp");
        fs::write(&file_path, b"data").unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let abs_cstr = CString::new(file_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_unlinkat as i32);
        req.push_arg(libc::AT_FDCWD)
            .push_arg(abs_cstr.as_ptr())
            .push_arg(0u64);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(!file_path.exists());
    }

    #[test]
    fn unlinkat_allowed_path_ugid_set() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("tmp");
        fs::write(&file_path, b"data").unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("tmp").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_unlinkat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(0u64);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn unlinkat_allowed_path_requires_parent_not_file() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("tmp");
        fs::write(&file_path, b"data").unwrap();
        let ruleset = allow_ruleset(vec![file_path.as_path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("tmp").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_unlinkat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(0u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
        assert!(file_path.exists());
    }

    #[test]
    fn unlinkat_denied_returns_eperm() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("tmp");
        fs::write(&file_path, b"data").unwrap();
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("tmp").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_unlinkat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(0u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
        assert!(file_path.exists());
    }

    #[test]
    fn unlinkat_symlink_does_not_touch_target() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"data").unwrap();
        let link_path = dir.path().join("link");
        symlink(&target, &link_path).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("link").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_unlinkat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(0u64);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(!link_path.exists());
        assert!(target.exists());
    }

    #[test]
    fn unlinkat_invalid_flags_returns_eopnotsupp() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("tmp");
        fs::write(&file_path, b"data").unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("tmp").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_unlinkat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(libc::AT_SYMLINK_NOFOLLOW as u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EOPNOTSUPP),
            other => panic!("expected EOPNOTSUPP, got {:?}", other),
        }
        assert!(file_path.exists());
    }

    #[test]
    fn unlinkat_removedir_removes_directory() {
        let dir = tempdir().unwrap();
        let child_dir = dir.path().join("child");
        fs::create_dir(&child_dir).unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("child").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_unlinkat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(libc::AT_REMOVEDIR as u64);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(!child_dir.exists());
    }

    #[test]
    fn link_same_dir_allows_and_denies_without_rule() {
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("source");
        let dst_path = dir.path().join("linked");
        fs::write(&src_path, b"hello").unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ | Permissions::WRITE);
        let src_cstr = CString::new(src_path.as_os_str().as_bytes()).unwrap();
        let dst_cstr = CString::new(dst_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_link as i32);
        req.push_arg(src_cstr.as_ptr()).push_arg(dst_cstr.as_ptr());

        expect_eid_guard(&req, &ruleset);
        let src_meta = fs::metadata(&src_path).unwrap();
        let dst_meta = fs::metadata(&dst_path).unwrap();
        assert_eq!(src_meta.ino(), dst_meta.ino());
        assert_eq!(src_meta.nlink(), dst_meta.nlink());
        assert_eq!(fs::read(&dst_path).unwrap(), b"hello");

        let denied_dst = dir.path().join("denied");
        let denied_cstr = CString::new(denied_dst.as_os_str().as_bytes()).unwrap();
        let mut deny_req = FakeSeccompReq::new(libc::SYS_link as i32);
        deny_req
            .push_arg(src_cstr.as_ptr())
            .push_arg(denied_cstr.as_ptr());

        match handle_path_syscall::<_, UgidNoOp>(&deny_req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
        assert!(!denied_dst.exists());
    }

    #[test]
    fn link_existing_destination_returns_eexist() {
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("source");
        let dst_path = dir.path().join("existing");
        fs::write(&src_path, b"hello").unwrap();
        fs::write(&dst_path, b"world").unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ | Permissions::WRITE);
        let src_cstr = CString::new(src_path.as_os_str().as_bytes()).unwrap();
        let dst_cstr = CString::new(dst_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_link as i32);
        req.push_arg(src_cstr.as_ptr()).push_arg(dst_cstr.as_ptr());

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EEXIST),
            other => panic!("expected EEXIST, got {:?}", other),
        }
        assert_eq!(fs::read(&dst_path).unwrap(), b"world");
    }

    #[test]
    fn link_across_directories_checks_permission_hierarchy() {
        let base = tempdir().unwrap();
        let src_dir = base.path().join("src");
        let dest_lower = base.path().join("dest-lower");
        let dest_broader = base.path().join("dest-broader");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dest_lower).unwrap();
        fs::create_dir_all(&dest_broader).unwrap();

        let src_file = src_dir.join("file");
        fs::write(&src_file, b"data").unwrap();
        let dest_lower_path = dest_lower.join("linked");
        let dest_broader_path = dest_broader.join("linked");

        let src_canon = fs::canonicalize(&src_dir).unwrap();
        let lower_canon = fs::canonicalize(&dest_lower).unwrap();
        let broader_canon = fs::canonicalize(&dest_broader).unwrap();

        let ruleset_allow = RuleSet {
            rules: vec![
                Rule::Allow(Permissions::READ | Permissions::WRITE, src_canon.clone()),
                Rule::Allow(Permissions::WRITE, lower_canon),
            ],
        };

        let src_cstr = CString::new(src_file.as_os_str().as_bytes()).unwrap();
        let dest_lower_cstr = CString::new(dest_lower_path.as_os_str().as_bytes()).unwrap();
        let mut allow_req = FakeSeccompReq::new(libc::SYS_link as i32);
        allow_req
            .push_arg(src_cstr.as_ptr())
            .push_arg(dest_lower_cstr.as_ptr());
        handle_path_syscall::<_, UgidNoOp>(&allow_req, &ruleset_allow).unwrap();
        assert!(dest_lower_path.exists());

        let ruleset_deny = RuleSet {
            rules: vec![
                Rule::Allow(Permissions::READ, src_canon),
                Rule::Allow(Permissions::READ | Permissions::WRITE, broader_canon),
            ],
        };
        let dest_broader_cstr = CString::new(dest_broader_path.as_os_str().as_bytes()).unwrap();
        let mut deny_req = FakeSeccompReq::new(libc::SYS_link as i32);
        deny_req
            .push_arg(src_cstr.as_ptr())
            .push_arg(dest_broader_cstr.as_ptr());

        match handle_path_syscall::<_, UgidNoOp>(&deny_req, &ruleset_deny) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EXDEV),
            other => panic!("expected EXDEV, got {:?}", other),
        }
        assert!(!dest_broader_path.exists());
    }

    #[test]
    fn link_source_symlink_creates_symlink_hardlink() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target");
        fs::write(&target_path, b"target").unwrap();
        let link_path = dir.path().join("src-symlink");
        symlink(&target_path, &link_path).unwrap();
        let new_link_path = dir.path().join("new-link");

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ | Permissions::WRITE);
        let link_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();
        let new_link_cstr = CString::new(new_link_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_link as i32);
        req.push_arg(link_cstr.as_ptr())
            .push_arg(new_link_cstr.as_ptr());

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        let src_meta = fs::symlink_metadata(&link_path).unwrap();
        let new_meta = fs::symlink_metadata(&new_link_path).unwrap();
        assert!(new_meta.file_type().is_symlink());
        assert_eq!(src_meta.ino(), new_meta.ino());
        assert_eq!(fs::read_link(&new_link_path).unwrap(), target_path);
    }

    #[test]
    fn link_destination_directory_symlink_supported() {
        let base = tempdir().unwrap();
        let src_dir = base.path().join("src");
        let dest_dir = base.path().join("dest");
        let dest_symlink = base.path().join("dest-link");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dest_dir).unwrap();
        symlink(&dest_dir, &dest_symlink).unwrap();

        let src_file = src_dir.join("file");
        fs::write(&src_file, b"payload").unwrap();
        let dest_path = dest_symlink.join("linked");

        let ruleset = allow_ruleset(
            vec![src_dir.as_path(), dest_dir.as_path()],
            Permissions::READ | Permissions::WRITE,
        );
        let src_cstr = CString::new(src_file.as_os_str().as_bytes()).unwrap();
        let dest_cstr = CString::new(dest_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_link as i32);
        req.push_arg(src_cstr.as_ptr()).push_arg(dest_cstr.as_ptr());

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(dest_path.exists());
        assert_eq!(fs::read(&dest_path).unwrap(), b"payload");
        assert!(dest_dir.join("linked").exists());
    }

    #[test]
    fn open_allowed_absolute_path_opens_it() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"open test").unwrap();
        let path = tmp.path().to_path_buf();

        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::READ);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(libc::O_RDONLY as u64)
            .push_arg(0u64);

        let result = handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        if let NotifiedSyscallResult::Fd(fd) = result {
            let mut file = File::from(fd);
            let mut content = String::new();
            use std::io::Read;
            file.read_to_string(&mut content).unwrap();
            assert_eq!(content, "open test");
        } else {
            panic!("Expected Fd result, got {:?}", result);
        }
    }

    #[test]
    fn open_regular_file_with_nofollow_succeeds() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"nofollow test").unwrap();
        let path = tmp.path().to_path_buf();

        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::READ);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg((libc::O_RDONLY | libc::O_NOFOLLOW) as u64)
            .push_arg(0u64);

        let result = handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        let NotifiedSyscallResult::Fd(fd) = result else {
            panic!("Expected Fd result, got {result:?}");
        };

        let mut file = File::from(fd);
        let mut content = String::new();
        use std::io::Read;
        file.read_to_string(&mut content).unwrap();
        assert_eq!(content, "nofollow test");
    }

    #[test]
    fn open_allowed_path_ugid_set() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::READ);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(libc::O_RDONLY as u64)
            .push_arg(0u64);

        FakeUgidSetter::clear();
        let res = handle_path_syscall::<_, FakeUgidSetter>(&req, &ruleset);
        assert!(matches!(res, Ok(NotifiedSyscallResult::Fd(_))));
        FakeUgidSetter::assert_eid_called();
    }

    #[test]
    fn interactive_open_dev_tty_opens_target_tty() {
        let pty_pair = crate::terminal::open_pty_pair().unwrap();
        let ruleset = allow_ruleset(vec![Path::new("/dev/tty")], Permissions::READ);
        let path_cstr = CString::new("/dev/tty").unwrap();
        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg((libc::O_RDONLY | libc::O_NOFOLLOW) as u64)
            .push_arg(0u64);

        let result = handle_path_syscall_with_exec::<_, UgidNoOp>(
            &req,
            &ruleset,
            None,
            Some(pty_pair.slave.as_fd()),
        )
        .unwrap();
        let NotifiedSyscallResult::Fd(fd) = result else {
            panic!("Expected Fd result, got {result:?}");
        };

        assert_eq!(
            fstat(fd.as_raw_fd()).unwrap().st_rdev,
            fstat(pty_pair.slave.as_raw_fd()).unwrap().st_rdev
        );
    }

    #[test]
    fn open_directory_requires_only_read_permission() {
        let dir = tempdir().unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ);
        let path_cstr = CString::new(dir.path().as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg((libc::O_RDONLY | libc::O_DIRECTORY) as u64)
            .push_arg(0u64);

        let result = handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        let NotifiedSyscallResult::Fd(fd) = result else {
            panic!("Expected Fd result, got {result:?}");
        };
        assert!(File::from(fd).metadata().unwrap().is_dir());
    }

    #[test]
    fn open_tmpfile_creates_unnamed_file_in_allowed_directory() {
        let dir = tempdir().unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let path_cstr = CString::new(dir.path().as_os_str().as_bytes()).unwrap();
        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg((libc::O_TMPFILE | libc::O_RDWR) as u64)
            .push_arg(0o600u64);

        let result = handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        let NotifiedSyscallResult::Fd(fd) = result else {
            panic!("Expected Fd result, got {result:?}");
        };
        let mut file = File::from(fd);
        file.write_all(b"temporary payload").unwrap();

        assert_eq!(file.metadata().unwrap().nlink(), 0);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn open_tmpfile_requires_write_permission_on_directory() {
        let dir = tempdir().unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ);
        let path_cstr = CString::new(dir.path().as_os_str().as_bytes()).unwrap();
        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg((libc::O_TMPFILE | libc::O_RDWR) as u64)
            .push_arg(0o600u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {other:?}"),
        }
    }

    #[test]
    fn open_denied_path_returns_eperm() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(libc::O_RDONLY as u64)
            .push_arg(0u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn open_allowed_path_with_invalid_notification_returns_eperm() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::READ);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(libc::O_RDONLY as u64)
            .push_arg(0u64)
            .deny_validation();

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn open_relative_path_opens_it() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        fs::write(&file_path, b"relative content").unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ);

        let _guard = CurrentDirectoryGuard::new_with_cwd(dir.path());

        // 1. Open "file"
        let rel_cstr = CString::new("file").unwrap();
        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(rel_cstr.as_ptr())
            .push_arg(libc::O_RDONLY as u64)
            .push_arg(0u64);

        let result = handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        if let NotifiedSyscallResult::Fd(fd) = result {
            let mut file = File::from(fd);
            let mut content = String::new();
            use std::io::Read;
            file.read_to_string(&mut content).unwrap();
            assert_eq!(content, "relative content");
        } else {
            panic!("Expected Fd result for 'file', got {:?}", result);
        }

        // 2. Open "./file"
        let dot_rel_cstr = CString::new("./file").unwrap();
        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(dot_rel_cstr.as_ptr())
            .push_arg(libc::O_RDONLY as u64)
            .push_arg(0u64);

        let result = handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        if let NotifiedSyscallResult::Fd(fd) = result {
            let mut file = File::from(fd);
            let mut content = String::new();
            use std::io::Read;
            file.read_to_string(&mut content).unwrap();
            assert_eq!(content, "relative content");
        } else {
            panic!("Expected Fd result for './file', got {:?}", result);
        }

        // 3. Test ".." resolution
        let subdir = dir.path().join("subdir");
        fs::create_dir(&subdir).unwrap();
        std::env::set_current_dir(&subdir).unwrap();

        let dotdot_rel_cstr = CString::new("../file").unwrap();
        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(dotdot_rel_cstr.as_ptr())
            .push_arg(libc::O_RDONLY as u64)
            .push_arg(0u64);

        let result = handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        if let NotifiedSyscallResult::Fd(fd) = result {
            let mut file = File::from(fd);
            let mut content = String::new();
            use std::io::Read;
            file.read_to_string(&mut content).unwrap();
            assert_eq!(content, "relative content");
        } else {
            panic!("Expected Fd result for '../file', got {:?}", result);
        }
    }

    #[test]
    fn open_symbolic_link_opens_it() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"content").unwrap();
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ);
        let link_cstr = CString::new(link.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(link_cstr.as_ptr())
            .push_arg(libc::O_RDONLY as u64)
            .push_arg(0u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Fd(fd)) => {
                let mut file = File::from(fd);
                use std::io::Read;
                let mut content = String::new();
                file.read_to_string(&mut content).unwrap();
                assert_eq!(content, "content");
            }
            other => panic!("unexpected result: {:?}", other),
        }

        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(link_cstr.as_ptr())
            .push_arg((libc::O_RDONLY | libc::O_NOFOLLOW) as u64)
            .push_arg(0u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::ELOOP),
            other => panic!("expected ELOOP for O_NOFOLLOW on symlink, got {:?}", other),
        }
    }

    #[test]
    fn open_symlink_with_path_and_nofollow_opens_symlink_itself() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"content").unwrap();
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ);
        let link_cstr = CString::new(link.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(link_cstr.as_ptr())
            .push_arg((libc::O_PATH | libc::O_NOFOLLOW) as u64)
            .push_arg(0u64);

        let result = handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        let NotifiedSyscallResult::Fd(fd) = result else {
            panic!("Expected Fd result, got {result:?}");
        };

        let opened = fstat(fd.as_raw_fd()).unwrap();
        let link_metadata = fs::symlink_metadata(&link).unwrap();
        assert_eq!(opened.st_dev, link_metadata.dev());
        assert_eq!(opened.st_ino, link_metadata.ino());
    }

    #[test]
    fn open_new_file_at_allowed_absolute_dir_creates_it() {
        let _ = env_logger::builder().is_test(true).try_init();
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("newfile");

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);

        let file_cstr = CString::new(file_path.as_os_str().as_bytes()).unwrap();
        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(file_cstr.as_ptr())
            .push_arg((libc::O_CREAT | libc::O_WRONLY) as u64)
            .push_arg(0o644u64);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(file_path.exists());
    }

    #[test]
    fn open_new_file_at_allowed_dir_ugid_set() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("newfile");
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let file_cstr = CString::new(file_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(file_cstr.as_ptr())
            .push_arg((libc::O_CREAT | libc::O_WRONLY) as u64)
            .push_arg(0o644u64);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn open_new_file_at_invalid_notification_returns_eperm() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("newfile");
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let file_cstr = CString::new(file_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(file_cstr.as_ptr())
            .push_arg((libc::O_CREAT | libc::O_WRONLY) as u64)
            .push_arg(0o644u64)
            .deny_validation();

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn open_new_file_at_denied_dir_returns_eperm() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("newfile");
        // Only READ permission, but we try to create (WRITE implied/needed)
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ);
        let file_cstr = CString::new(file_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(file_cstr.as_ptr())
            .push_arg((libc::O_CREAT | libc::O_WRONLY) as u64)
            .push_arg(0o644u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn open_new_file_at_allowed_relative_dir_creates_it() {
        let _ = env_logger::builder().is_test(true).try_init();

        let dir = tempdir().unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);

        let _guard = CurrentDirectoryGuard::new_with_cwd(dir.path());

        // 1. "./newfile"
        let file_path = dir.path().join("newfile");
        let rel_cstr = CString::new("./newfile").unwrap();
        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(rel_cstr.as_ptr())
            .push_arg((libc::O_CREAT | libc::O_WRONLY) as u64)
            .push_arg(0o644u64);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(file_path.exists());

        // 2. "subdir/newfile"
        let subdir = dir.path().join("subdir");
        fs::create_dir(&subdir).unwrap();
        let file_path_subdir = subdir.join("newfile");
        let rel_cstr_subdir = CString::new("subdir/newfile").unwrap();
        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(rel_cstr_subdir.as_ptr())
            .push_arg((libc::O_CREAT | libc::O_WRONLY) as u64)
            .push_arg(0o644u64);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(file_path_subdir.exists());

        // 3. "../newfile_parent" (from subdir)
        std::env::set_current_dir(&subdir).unwrap();
        let file_path_parent = dir.path().join("newfile_parent");
        let rel_cstr_parent = CString::new("../newfile_parent").unwrap();
        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(rel_cstr_parent.as_ptr())
            .push_arg((libc::O_CREAT | libc::O_WRONLY) as u64)
            .push_arg(0o644u64);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(file_path_parent.exists());
    }

    #[test]
    fn open_new_file_at_allowed_symbolic_link_dir_creates_it() {
        let dir = tempdir().unwrap();
        let allowed_dir = dir.path().join("allowed_dir");
        fs::create_dir(&allowed_dir).unwrap();
        let ruleset = allow_ruleset(vec![allowed_dir.as_path()], Permissions::WRITE);

        // Case 1: Symlink inside temp dir pointing to allowed dir (relative)
        let link_to_allowed = dir.path().join("link_to_allowed");
        symlink("allowed_dir", &link_to_allowed).unwrap();

        let file1 = allowed_dir.join("file1");
        let path_cstr = CString::new(link_to_allowed.join("file1").as_os_str().as_bytes()).unwrap();
        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg((libc::O_CREAT | libc::O_WRONLY) as u64)
            .push_arg(0o644u64);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(file1.exists());

        // Case 2: Symlink pointing to absolute path of allowed dir
        let link_abs = dir.path().join("link_abs");
        symlink(&allowed_dir, &link_abs).unwrap();
        let file2 = allowed_dir.join("file2");
        let path_cstr = CString::new(link_abs.join("file2").as_os_str().as_bytes()).unwrap();
        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg((libc::O_CREAT | libc::O_WRONLY) as u64)
            .push_arg(0o644u64);
        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(file2.exists());
    }

    #[test]
    fn open_new_file_at_denied_symoblic_link_dir_returns_eperm() {
        let dir = tempdir().unwrap();
        let allowed_dir = dir.path().join("allowed");
        let denied_dir = dir.path().join("denied");
        fs::create_dir(&allowed_dir).unwrap();
        fs::create_dir(&denied_dir).unwrap();

        let ruleset = allow_ruleset(vec![allowed_dir.as_path()], Permissions::WRITE);

        // Case 1: Symlink points to relative denied dir "../denied"
        let link_rel = allowed_dir.join("link_rel");
        symlink("../denied", &link_rel).unwrap();

        let target_rel = link_rel.join("newfile1");
        let path_cstr = CString::new(target_rel.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg((libc::O_CREAT | libc::O_WRONLY) as u64)
            .push_arg(0o644u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!(
                "expected EPERM for relative link to denied dir, got {:?}",
                other
            ),
        }
        assert!(!denied_dir.join("newfile1").exists());

        // Case 2: Symlink points to absolute denied dir
        let link_abs = allowed_dir.join("link_abs");
        symlink(&denied_dir, &link_abs).unwrap();

        let target_abs = link_abs.join("newfile2");
        let path_cstr = CString::new(target_abs.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_open as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg((libc::O_CREAT | libc::O_WRONLY) as u64)
            .push_arg(0o644u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!(
                "expected EPERM for absolute link to denied dir, got {:?}",
                other
            ),
        }
        assert!(!denied_dir.join("newfile2").exists());
    }

    #[test]
    fn openat_allowed_absolute_path_opens_it() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"openat test").unwrap();
        let path = tmp.path().to_path_buf();

        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::READ);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_openat as i32);
        req.push_arg(libc::AT_FDCWD as u64)
            .push_arg(path_cstr.as_ptr())
            .push_arg(libc::O_RDONLY as u64)
            .push_arg(0u64);

        let result = handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        if let NotifiedSyscallResult::Fd(fd) = result {
            let mut file = File::from(fd);
            let mut content = String::new();
            use std::io::Read;
            file.read_to_string(&mut content).unwrap();
            assert_eq!(content, "openat test");
        } else {
            panic!("Expected Fd result, got {:?}", result);
        }
    }

    #[test]
    fn openat_allowed_path_ugid_set() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::READ);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_openat as i32);
        req.push_arg(libc::AT_FDCWD as u64)
            .push_arg(path_cstr.as_ptr())
            .push_arg(libc::O_RDONLY as u64)
            .push_arg(0u64);

        FakeUgidSetter::clear();
        let res = handle_path_syscall::<_, FakeUgidSetter>(&req, &ruleset);
        assert!(matches!(res, Ok(NotifiedSyscallResult::Fd(_))));
        FakeUgidSetter::assert_eid_called();
    }

    #[test]
    fn openat_denied_path_returns_eperm() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_openat as i32);
        req.push_arg(libc::AT_FDCWD as u64)
            .push_arg(path_cstr.as_ptr())
            .push_arg(libc::O_RDONLY as u64)
            .push_arg(0u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn openat_allowed_path_with_invalid_notification_returns_eperm() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let ruleset = allow_ruleset(vec![path.as_path()], Permissions::READ);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_openat as i32);
        req.push_arg(libc::AT_FDCWD as u64)
            .push_arg(path_cstr.as_ptr())
            .push_arg(libc::O_RDONLY as u64)
            .push_arg(0u64)
            .deny_validation();

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn openat_relative_path_opens_it() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("file");
        fs::write(&file_path, b"relative content").unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ);

        let mut dirfd_path = FdBackedPath::open(dir.path(), FdBackedPathFlags::empty()).unwrap();

        // 1. Open "file"
        let rel_cstr = CString::new("file").unwrap();
        let mut req = FakeSeccompReq::new(libc::SYS_openat as i32);
        req.push_arg(dirfd_path.fd().as_raw_fd())
            .push_arg(rel_cstr.as_ptr())
            .push_arg(libc::O_RDONLY as u64)
            .push_arg(0u64);

        let result = handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        if let NotifiedSyscallResult::Fd(fd) = result {
            let mut file = File::from(fd);
            let mut content = String::new();
            use std::io::Read;
            file.read_to_string(&mut content).unwrap();
            assert_eq!(content, "relative content");
        } else {
            panic!("Expected Fd result for 'file', got {:?}", result);
        }

        // 2. Open "./file"
        let dot_rel_cstr = CString::new("./file").unwrap();
        let mut req = FakeSeccompReq::new(libc::SYS_openat as i32);
        req.push_arg(dirfd_path.fd().as_raw_fd())
            .push_arg(dot_rel_cstr.as_ptr())
            .push_arg(libc::O_RDONLY as u64)
            .push_arg(0u64);

        let result = handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        if let NotifiedSyscallResult::Fd(fd) = result {
            let mut file = File::from(fd);
            let mut content = String::new();
            use std::io::Read;
            file.read_to_string(&mut content).unwrap();
            assert_eq!(content, "relative content");
        } else {
            panic!("Expected Fd result for './file', got {:?}", result);
        }

        // 3. Test ".." resolution
        let subdir = dir.path().join("subdir");
        fs::create_dir(&subdir).unwrap();

        dirfd_path = FdBackedPath::open(subdir.as_path(), FdBackedPathFlags::empty()).unwrap();

        let dotdot_rel_cstr = CString::new("../file").unwrap();
        let mut req = FakeSeccompReq::new(libc::SYS_openat as i32);
        req.push_arg(dirfd_path.fd().as_raw_fd())
            .push_arg(dotdot_rel_cstr.as_ptr())
            .push_arg(libc::O_RDONLY as u64)
            .push_arg(0u64);

        let result = handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        if let NotifiedSyscallResult::Fd(fd) = result {
            let mut file = File::from(fd);
            let mut content = String::new();
            use std::io::Read;
            file.read_to_string(&mut content).unwrap();
            assert_eq!(content, "relative content");
        } else {
            panic!("Expected Fd result for '../file', got {:?}", result);
        }
    }

    #[test]
    fn mkdir_allowed_path_creates_directory() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("new_dir");
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_mkdir as i32);
        req.push_arg(path_cstr.as_ptr()).push_arg(0o755u64);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(path.is_dir());
    }

    #[test]
    fn mkdir_denied_path_returns_eperm() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("new_dir");
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_mkdir as i32);
        req.push_arg(path_cstr.as_ptr()).push_arg(0o755u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
        assert!(!path.exists());
    }

    #[test]
    fn mkdir_invalid_notification_returns_eperm() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("new_dir");
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_mkdir as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(0o755u64)
            .deny_validation();

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn mkdirat_allowed_path_creates_directory() {
        let dir = tempdir().unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("new_dir").unwrap();
        let new_dir_path = dir.path().join("new_dir");

        let mut req = FakeSeccompReq::new(libc::SYS_mkdirat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(0o755u64);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(new_dir_path.is_dir());
    }

    #[test]
    fn mkdirat_denied_path_returns_eperm() {
        let dir = tempdir().unwrap();
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("new_dir").unwrap();
        let new_dir_path = dir.path().join("new_dir");

        let mut req = FakeSeccompReq::new(libc::SYS_mkdirat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(0o755u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
        assert!(!new_dir_path.exists());
    }

    #[test]
    fn mkdirat_invalid_notification_returns_eperm() {
        let dir = tempdir().unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("new_dir").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_mkdirat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(0o755u64)
            .deny_validation();

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn rmdir_allowed_path_removes_directory() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("to_remove");
        fs::create_dir(&path).unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_rmdir as i32);
        req.push_arg(path_cstr.as_ptr());

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn rmdir_denied_path_returns_eperm() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("to_remove");
        fs::create_dir(&path).unwrap();
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_rmdir as i32);
        req.push_arg(path_cstr.as_ptr());

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
        assert!(path.exists());
    }

    #[test]
    fn rmdir_invalid_notification_returns_eperm() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("to_remove");
        fs::create_dir(&path).unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let path_cstr = CString::new(path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_rmdir as i32);
        req.push_arg(path_cstr.as_ptr()).deny_validation();

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn linkat_allowed_path_creates_hardlink() {
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("src");
        let dst_path = dir.path().join("dst");
        fs::write(&src_path, b"linkat").unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ | Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let src_cstr = CString::new("src").unwrap();
        let dst_cstr = CString::new("dst").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_linkat as i32);
        req.push_arg(dirfd)
            .push_arg(src_cstr.as_ptr())
            .push_arg(dirfd)
            .push_arg(dst_cstr.as_ptr())
            .push_arg(0);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(dst_path.exists());
        assert_eq!(fs::read(&dst_path).unwrap(), b"linkat");
    }

    #[test]
    fn linkat_invalid_flags_returns_einval() {
        let dir = tempdir().unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ | Permissions::WRITE);
        let src_cstr = CString::new("src").unwrap();
        let dst_cstr = CString::new("dst").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_linkat as i32);
        req.push_arg(libc::AT_FDCWD)
            .push_arg(src_cstr.as_ptr())
            .push_arg(libc::AT_FDCWD)
            .push_arg(dst_cstr.as_ptr())
            .push_arg(libc::AT_REMOVEDIR); // Invalid flag for linkat

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EINVAL),
            other => panic!("expected EINVAL, got {:?}", other),
        }
    }

    #[test]
    fn linkat_denied_returns_eperm() {
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("src");
        let dst_path = dir.path().join("dst");
        fs::write(&src_path, b"linkat").unwrap();
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let src_cstr = CString::new("src").unwrap();
        let dst_cstr = CString::new("dst").unwrap();

        // No rules
        let ruleset = RuleSet::default();

        let mut req = FakeSeccompReq::new(libc::SYS_linkat as i32);
        req.push_arg(dirfd)
            .push_arg(src_cstr.as_ptr())
            .push_arg(dirfd)
            .push_arg(dst_cstr.as_ptr())
            .push_arg(0);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
        assert!(!dst_path.exists());
    }

    #[test]
    fn linkat_ugid_set() {
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("src");
        fs::write(&src_path, b"linkat").unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ | Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let src_cstr = CString::new("src").unwrap();
        let dst_cstr = CString::new("dst").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_linkat as i32);
        req.push_arg(dirfd)
            .push_arg(src_cstr.as_ptr())
            .push_arg(dirfd)
            .push_arg(dst_cstr.as_ptr())
            .push_arg(0);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn linkat_empty_path_creates_hardlink() {
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("src");
        let dst_path = dir.path().join("dst");
        fs::write(&src_path, b"linkat").unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ | Permissions::WRITE);
        let src_file = File::open(&src_path).unwrap();
        let src_fd = src_file.as_raw_fd();
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let empty_cstr = CString::new("").unwrap();
        let dst_cstr = CString::new("dst").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_linkat as i32);
        req.push_arg(src_fd)
            .push_arg(empty_cstr.as_ptr())
            .push_arg(dirfd)
            .push_arg(dst_cstr.as_ptr())
            .push_arg(libc::AT_EMPTY_PATH);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(dst_path.exists());
        assert_eq!(fs::read(&dst_path).unwrap(), b"linkat");
    }

    #[test]
    fn linkat_symlink_nofollow_links_symlink() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target");
        fs::write(&target_path, b"target").unwrap();
        let link_path = dir.path().join("link");
        symlink("target", &link_path).unwrap();
        let dst_path = dir.path().join("dst");

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ | Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let link_cstr = CString::new("link").unwrap();
        let dst_cstr = CString::new("dst").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_linkat as i32);
        req.push_arg(dirfd)
            .push_arg(link_cstr.as_ptr())
            .push_arg(dirfd)
            .push_arg(dst_cstr.as_ptr())
            .push_arg(0); // Default behavior (NOFOLLOW for linkat)

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let dst_meta = fs::symlink_metadata(&dst_path).unwrap();
        assert!(dst_meta.file_type().is_symlink());
        let link_meta = fs::symlink_metadata(&link_path).unwrap();
        assert_eq!(dst_meta.ino(), link_meta.ino());
    }

    #[test]
    fn linkat_symlink_follow_links_target() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target");
        fs::write(&target_path, b"target").unwrap();
        let link_path = dir.path().join("link");
        symlink("target", &link_path).unwrap();
        let dst_path = dir.path().join("dst");

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ | Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let link_cstr = CString::new("link").unwrap();
        let dst_cstr = CString::new("dst").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_linkat as i32);
        req.push_arg(dirfd)
            .push_arg(link_cstr.as_ptr())
            .push_arg(dirfd)
            .push_arg(dst_cstr.as_ptr())
            .push_arg(libc::AT_SYMLINK_FOLLOW);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();

        let dst_meta = fs::symlink_metadata(&dst_path).unwrap();
        assert!(dst_meta.file_type().is_file());
        let target_meta = fs::metadata(&target_path).unwrap();
        assert_eq!(dst_meta.ino(), target_meta.ino());
    }

    #[test]
    fn symlink_allowed_path_creates_link() {
        let dir = tempdir().unwrap();
        let link_path = dir.path().join("mylink");
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let link_path_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();
        let target = CString::new("target").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_symlink as i32);
        req.push_arg(target.as_ptr())
            .push_arg(link_path_cstr.as_ptr());

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(link_path.is_symlink());
        assert_eq!(
            fs::read_link(&link_path).unwrap().to_str().unwrap(),
            "target"
        );
    }

    #[test]
    fn symlink_denied_path_returns_eperm() {
        let dir = tempdir().unwrap();
        let link_path = dir.path().join("mylink");
        let link_path_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();
        let target = CString::new("target").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_symlink as i32);
        req.push_arg(target.as_ptr())
            .push_arg(link_path_cstr.as_ptr());

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
        assert!(!link_path.exists());
    }

    #[test]
    fn symlink_invalid_notification_returns_eperm() {
        let dir = tempdir().unwrap();
        let link_path = dir.path().join("mylink");
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let link_path_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();
        let target = CString::new("target").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_symlink as i32);
        req.push_arg(target.as_ptr())
            .push_arg(link_path_cstr.as_ptr())
            .deny_validation();

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn symlink_allowed_path_ugid_set() {
        let dir = tempdir().unwrap();
        let link_path = dir.path().join("mylink");
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let link_path_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();
        let target = CString::new("target").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_symlink as i32);
        req.push_arg(target.as_ptr())
            .push_arg(link_path_cstr.as_ptr());

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn symlinkat_allowed_path_creates_link() {
        let dir = tempdir().unwrap();
        let link_path = dir.path().join("mylink");
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("mylink").unwrap();
        let target = CString::new("target").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_symlinkat as i32);
        req.push_arg(target.as_ptr())
            .push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr());

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(link_path.is_symlink());
        assert_eq!(
            fs::read_link(&link_path).unwrap().to_str().unwrap(),
            "target"
        );
    }

    #[test]
    fn symlinkat_denied_path_returns_eperm() {
        let dir = tempdir().unwrap();
        let link_path = dir.path().join("mylink");
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("mylink").unwrap();
        let target = CString::new("target").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_symlinkat as i32);
        req.push_arg(target.as_ptr())
            .push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr());

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
        assert!(!link_path.exists());
    }

    #[test]
    fn symlinkat_allowed_path_ugid_set() {
        let dir = tempdir().unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("mylink").unwrap();
        let target = CString::new("target").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_symlinkat as i32);
        req.push_arg(target.as_ptr())
            .push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr());

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn symlink_target_does_not_need_access() {
        let dir = tempdir().unwrap();
        let link_path = dir.path().join("mylink");
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let link_path_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();

        // This target path is NOT in the ruleset
        let target_str = "/non-existent/denied/path";
        let target = CString::new(target_str).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_symlink as i32);
        req.push_arg(target.as_ptr())
            .push_arg(link_path_cstr.as_ptr());

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        assert!(link_path.is_symlink());
        assert_eq!(
            fs::read_link(&link_path).unwrap().to_str().unwrap(),
            target_str
        );
    }

    #[test]
    fn mknod_allowed_path_creates_fifo() {
        let dir = tempdir().unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let fifo_path = dir.path().join("fifo");
        let path_cstr = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_mknod as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(libc::S_IFIFO | 0o644)
            .push_arg(0u64);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        let metadata = fs::metadata(&fifo_path).unwrap();
        assert_eq!(metadata.file_type().is_fifo(), true);
    }

    #[test]
    fn mknod_denied_path_returns_eperm() {
        let dir = tempdir().unwrap();
        let fifo_path = dir.path().join("fifo");
        let path_cstr = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_mknod as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(libc::S_IFIFO | 0o644)
            .push_arg(0u64);

        match handle_path_syscall::<_, UgidNoOp>(&req, &RuleSet::default()) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
        assert!(!fifo_path.exists());
    }

    #[test]
    fn mknod_dev_tty_device_returns_eperm() {
        let dir = tempdir().unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let tty_path = dir.path().join("tty");
        let path_cstr = CString::new(tty_path.as_os_str().as_bytes()).unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_mknod as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(libc::S_IFCHR | 0o600)
            .push_arg(makedev(5, 0));

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {other:?}"),
        }
        assert!(!tty_path.exists());
    }

    #[test]
    fn protected_tty_devices_include_alias_and_controlling_terminal() {
        let controlling_terminal = makedev(136, 42);
        assert!(is_protected_tty_device(
            makedev(5, 0),
            Some(controlling_terminal)
        ));
        assert!(is_protected_tty_device(
            controlling_terminal,
            Some(controlling_terminal)
        ));
        assert!(!is_protected_tty_device(
            makedev(136, 43),
            Some(controlling_terminal)
        ));
    }

    #[test]
    fn mknodat_allowed_path_creates_fifo() {
        let dir = tempdir().unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("fifo").unwrap();
        let fifo_path = dir.path().join("fifo");

        let mut req = FakeSeccompReq::new(libc::SYS_mknodat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(libc::S_IFIFO | 0o644)
            .push_arg(0u64);

        handle_path_syscall::<_, UgidNoOp>(&req, &ruleset).unwrap();
        let metadata = fs::metadata(&fifo_path).unwrap();
        assert_eq!(metadata.file_type().is_fifo(), true);
    }

    #[test]
    fn mknodat_allowed_path_ugid_set() {
        let dir = tempdir().unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("fifo").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_mknodat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(libc::S_IFIFO | 0o644)
            .push_arg(0u64);

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn mknodat_invalid_notification_returns_eperm() {
        let dir = tempdir().unwrap();
        let ruleset = allow_ruleset(vec![dir.path()], Permissions::WRITE);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("fifo").unwrap();

        let mut req = FakeSeccompReq::new(libc::SYS_mknodat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(libc::S_IFIFO | 0o644)
            .push_arg(0u64)
            .deny_validation();

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }

    #[test]
    fn readlink_absolute_symlink_writes_target() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target-file");
        File::create(&target_path).unwrap();
        let link_path = dir.path().join("link");
        symlink(&target_path, &link_path).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ);
        let link_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();
        let expected = target_path.as_os_str().as_bytes();
        let mut buf = vec![0u8; 256];

        let mut req = FakeSeccompReq::new(libc::SYS_readlink as i32);
        req.push_arg(link_cstr.as_ptr())
            .push_arg(buf.as_mut_ptr() as usize)
            .push_arg(buf.len());

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(val)) => {
                assert_eq!(val as usize, expected.len());
                assert_eq!(&buf[..expected.len()], expected);
                // readlink does not NUL-terminate, so untouched bytes stay zero.
                assert_eq!(buf[expected.len()], 0);
            }
            other => panic!("expected Int, got {:?}", other),
        }
    }

    #[test]
    fn readlinkat_relative_symlink_writes_target() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target-file");
        File::create(&target_path).unwrap();
        let link_path = dir.path().join("link");
        symlink(&target_path, &link_path).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ);
        let dir_file = File::open(dir.path()).unwrap();
        let dirfd = dir_file.as_raw_fd();
        let rel_cstr = CString::new("link").unwrap();
        let expected = target_path.as_os_str().as_bytes();
        let mut buf = vec![0u8; 256];

        let mut req = FakeSeccompReq::new(libc::SYS_readlinkat as i32);
        req.push_arg(dirfd)
            .push_arg(rel_cstr.as_ptr())
            .push_arg(buf.as_mut_ptr() as usize)
            .push_arg(buf.len());

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(val)) => {
                assert_eq!(val as usize, expected.len());
                assert_eq!(&buf[..expected.len()], expected);
            }
            other => panic!("expected Int, got {:?}", other),
        }
    }

    #[test]
    fn readlink_truncates_to_bufsiz() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target-file");
        File::create(&target_path).unwrap();
        let link_path = dir.path().join("link");
        symlink(&target_path, &link_path).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ);
        let link_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();
        let expected = target_path.as_os_str().as_bytes();
        // Buffer smaller than the link target: readlink truncates silently.
        let mut buf = vec![0xffu8; 4];

        let mut req = FakeSeccompReq::new(libc::SYS_readlink as i32);
        req.push_arg(link_cstr.as_ptr())
            .push_arg(buf.as_mut_ptr() as usize)
            .push_arg(buf.len());

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(val)) => {
                assert_eq!(val as usize, buf.len());
                assert_eq!(&buf[..], &expected[..buf.len()]);
            }
            other => panic!("expected Int, got {:?}", other),
        }
    }

    #[test]
    fn readlink_zero_bufsiz_returns_einval() {
        let ruleset = RuleSet::default();
        let mut req = FakeSeccompReq::new(libc::SYS_readlink as i32);
        req.push_arg(0).push_arg(0).push_arg(0usize);

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EINVAL),
            other => panic!("expected EINVAL, got {:?}", other),
        }
    }

    #[test]
    fn readlink_non_symlink_returns_einval() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("regular");
        File::create(&file_path).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ);
        let file_cstr = CString::new(file_path.as_os_str().as_bytes()).unwrap();
        let mut buf = vec![0u8; 256];

        let mut req = FakeSeccompReq::new(libc::SYS_readlink as i32);
        req.push_arg(file_cstr.as_ptr())
            .push_arg(buf.as_mut_ptr() as usize)
            .push_arg(buf.len());

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EINVAL),
            other => panic!("expected EINVAL, got {:?}", other),
        }
    }

    #[test]
    fn readlink_allowed_path_sets_eid_guard() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target-file");
        File::create(&target_path).unwrap();
        let link_path = dir.path().join("link");
        symlink(&target_path, &link_path).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ);
        let link_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();
        let mut buf = vec![0u8; 256];

        let mut req = FakeSeccompReq::new(libc::SYS_readlink as i32);
        req.push_arg(link_cstr.as_ptr())
            .push_arg(buf.as_mut_ptr() as usize)
            .push_arg(buf.len());

        expect_eid_guard(&req, &ruleset);
    }

    #[test]
    fn readlink_invalid_notification_returns_error() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target-file");
        File::create(&target_path).unwrap();
        let link_path = dir.path().join("link");
        symlink(&target_path, &link_path).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ);
        let link_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();
        let mut buf = vec![0u8; 256];

        let mut req = FakeSeccompReq::new(libc::SYS_readlink as i32);
        req.push_arg(link_cstr.as_ptr())
            .push_arg(buf.as_mut_ptr() as usize)
            .push_arg(buf.len())
            .deny_validation();

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM from invalid notification, got {:?}", other),
        }
        // The target buffer must be left untouched when the notification is stale.
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn readlink_translates_proc_self_magic_link() {
        // This just tests /proc/self/exe for the monitor itself
        let ruleset = allow_ruleset(vec![Path::new("/proc")], Permissions::READ);
        let path_cstr = CString::new("/proc/self/exe").unwrap();
        let expected = fs::read_link("/proc/self/exe").unwrap();
        let expected_bytes = expected.as_os_str().as_bytes();
        let mut buf = vec![0u8; 4096];

        let mut req = FakeSeccompReq::new(libc::SYS_readlink as i32);
        req.push_arg(path_cstr.as_ptr())
            .push_arg(buf.as_mut_ptr() as usize)
            .push_arg(buf.len());

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(val)) => {
                assert_eq!(val as usize, expected_bytes.len());
                assert_eq!(&buf[..expected_bytes.len()], expected_bytes);
            }
            other => panic!("expected Int, got {:?}", other),
        }
    }

    /// Forks a child that changes to `dir` and then blocks forever in `pause`.
    fn fork_paused_child_in(dir: &Path) -> nix::unistd::Pid {
        let dir_c = CString::new(dir.as_os_str().as_bytes()).unwrap();
        // SAFETY: the child only calls chdir/pause/_exit (async-signal-safe) and
        // never unwinds back into the multi-threaded test harness.
        match unsafe { nix::unistd::fork() }.expect("fork paused child") {
            nix::unistd::ForkResult::Child => unsafe {
                if libc::chdir(dir_c.as_ptr()) == 0 {
                    loop {
                        libc::pause();
                    }
                }
                libc::_exit(1);
            },
            nix::unistd::ForkResult::Parent { child } => child,
        }
    }

    /// Spins until `child`'s cwd is `expected`, so the readlink emulation
    /// observes the child after its `chdir` has taken effect.
    fn wait_until_cwd(child: nix::unistd::Pid, expected: &Path) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let link = format!("/proc/{}/cwd", child.as_raw());
        loop {
            if fs::read_link(&link).ok().as_deref() == Some(expected) {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "child {} never entered cwd {:?}",
                child,
                expected
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    fn kill_and_reap(child: nix::unistd::Pid) {
        let _ = nix::sys::signal::kill(child, nix::sys::signal::Signal::SIGKILL);
        let _ = nix::sys::wait::waitpid(child, None);
    }

    /// Runs `readlink(magic_link)` emulation against a paused child process
    fn assert_readlink_as_paused_child(
        magic_link: &str,
        expected: impl FnOnce(u32, &Path) -> Vec<u8>,
    ) {
        let child_dir = tempdir().unwrap();
        let child_path = fs::canonicalize(child_dir.path()).unwrap();

        // NOTE: This buffer should be constructed before the fork
        let path_bytes = CString::new(magic_link).unwrap().into_bytes_with_nul();
        let path_ptr = path_bytes.as_ptr() as u64;
        let mut buf = vec![0u8; 4096];
        let buf_ptr = buf.as_mut_ptr() as u64;

        let child = fork_paused_child_in(&child_path);
        let child_id = child.as_raw() as u32;

        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            wait_until_cwd(child, &child_path);

            let ruleset = allow_ruleset(
                vec![Path::new("/proc"), child_path.as_path()],
                Permissions::READ,
            );
            let want = expected(child_id, &child_path);

            let mut req = FakeSeccompReq::new(libc::SYS_readlink as i32);
            req.push_arg(path_ptr)
                .push_arg(buf_ptr)
                .push_arg(buf.len())
                .set_target(child_id, child_id);

            let written = match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
                Ok(NotifiedSyscallResult::Int(val)) => val as usize,
                other => panic!("expected Int for {magic_link}, got {:?}", other),
            };
            assert_eq!(written, want.len(), "wrong length for {magic_link}");

            // The write landed in the child's memory (copy-on-write), so read it
            // back from there rather than from the parent's buffer.
            let readback =
                copy_process_bytes(child_id, buf_ptr, written).expect("read child buffer");
            assert_eq!(
                readback, want,
                "readlink({magic_link}) did not resolve against the target pid"
            );
        }));

        kill_and_reap(child);
        outcome.unwrap();
    }

    #[test]
    fn readlink_proc_self_cwd_resolves_against_target_pid() {
        assert_readlink_as_paused_child("/proc/self/cwd", |_id, cwd| {
            cwd.as_os_str().as_bytes().to_vec()
        });
    }

    #[test]
    fn readlink_proc_thread_self_cwd_resolves_against_target_pid() {
        assert_readlink_as_paused_child("/proc/thread-self/cwd", |_id, cwd| {
            cwd.as_os_str().as_bytes().to_vec()
        });
    }

    #[test]
    fn readlink_bare_proc_self_returns_target_pid() {
        // The child is single-threaded, so its tgid equals its pid.
        assert_readlink_as_paused_child("/proc/self", |id, _cwd| id.to_string().into_bytes());
    }

    #[test]
    fn readlink_bare_proc_thread_self_returns_target_thread() {
        assert_readlink_as_paused_child("/proc/thread-self", |id, _cwd| {
            format!("{id}/task/{id}").into_bytes()
        });
    }

    #[test]
    fn readlink_non_procfs_self_symlink_is_not_translated() {
        // A real symlink literally named `self` off procfs must be read as-is,
        // never rewritten to a pid.
        let dir = tempdir().unwrap();
        let link_path = dir.path().join("self");
        symlink("regular-target", &link_path).unwrap();

        let ruleset = allow_ruleset(vec![dir.path()], Permissions::READ);
        let link_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();
        let mut buf = vec![0u8; 256];

        let mut req = FakeSeccompReq::new(libc::SYS_readlink as i32);
        req.push_arg(link_cstr.as_ptr())
            .push_arg(buf.as_mut_ptr() as usize)
            .push_arg(buf.len());

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Ok(NotifiedSyscallResult::Int(val)) => {
                let val = val as usize;
                assert_eq!(&buf[..val], b"regular-target");
            }
            other => panic!("expected Int, got {:?}", other),
        }
    }

    #[test]
    fn readlink_denied_path_returns_eperm() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target-file");
        File::create(&target_path).unwrap();
        let link_path = dir.path().join("link");
        symlink(&target_path, &link_path).unwrap();

        let ruleset = RuleSet::default();
        let link_cstr = CString::new(link_path.as_os_str().as_bytes()).unwrap();
        let mut buf = vec![0u8; 256];

        let mut req = FakeSeccompReq::new(libc::SYS_readlink as i32);
        req.push_arg(link_cstr.as_ptr())
            .push_arg(buf.as_mut_ptr() as usize)
            .push_arg(buf.len());

        match handle_path_syscall::<_, UgidNoOp>(&req, &ruleset) {
            Err(SyscallError::Errno(errno)) => assert_eq!(errno, Errno::EPERM),
            other => panic!("expected EPERM, got {:?}", other),
        }
    }
}

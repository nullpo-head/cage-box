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
use libseccomp::{ScmpNotifReq, ScmpNotifResp, error::SeccompErrno};
use log::{debug, error};
use nix::errno::Errno;
use nix::sys::stat::{FchmodatFlags, Mode};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};

use crate::rules::{FdBackedPath, Permissions, RuleSet};
use crate::seccomp::{
    self, PeekError, copy_process_path, get_process_cwd, get_process_fd_path,
    monitor_seccomp_notifications,
};

/// Enumeration of syscalls we should monitor, which are not covered by
/// Landlock. This list is not exhaustive yet.
static SYSCALL_TO_MONITOR: &[i32] = &[
    libc::SYS_chmod as i32,
    libc::SYS_fchmod as i32,
    libc::SYS_fchmodat as i32,
];

/// Sets up the seccomp notification filter and returns the notification file
/// descriptor of the installed filter.
pub fn setup_seccomp_filter() -> Result<RawFd> {
    let notif_fd = seccomp::setup_seccomp_filter(SYSCALL_TO_MONITOR.iter().copied())
        .with_context(|| format!("Failed to setup seccomp filter"))?;

    Ok(notif_fd)
}

/// Starts a background thread to monitor and hadle seccomp notifications.
pub fn start_monitoring(notif_fd: OwnedFd, ruleset: RuleSet) {
    let _ = std::thread::spawn(move || {
        monitor_seccomp_notifications(notif_fd.as_fd(), |req| {
            debug!("Received seccomp notification: {:?}", req);
            let result = match handle_path_syscall(req, &ruleset) {
                Ok(()) => 0,
                Err(SyscallError::Errno(errno)) => errno as i32,
                Err(SyscallError::Unexpected(e)) => {
                    error!("[BUG][monitor] Failed to handle syscall: {:?}", e);
                    Errno::EINVAL as i32
                }
            };
            let resp = ScmpNotifResp::new(req.id, 0, -result, 0);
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
    });
}

#[derive(Debug, thiserror::Error)]
enum SyscallError {
    /// Expected runtime error to be returned as an errno
    #[error("Syscall error: {0}")]
    Errno(Errno),
    /// Unrecoverable internal error that likely indicates a bug or unexpected environment.
    #[error(transparent)]
    Unexpected(anyhow::Error),
}

impl From<PeekError> for SyscallError {
    fn from(e: PeekError) -> Self {
        match e {
            PeekError::SyscallError(errno) => SyscallError::Errno(errno),
            PeekError::Unexpected(err) => SyscallError::Unexpected(err),
        }
    }
}

impl From<anyhow::Error> for SyscallError {
    fn from(e: anyhow::Error) -> Self {
        match e.downcast_ref::<PeekError>() {
            Some(PeekError::SyscallError(errno)) => SyscallError::Errno(errno.clone()),
            Some(PeekError::Unexpected(_)) => SyscallError::from(e),
            None => SyscallError::Unexpected(e),
        }
    }
}

impl From<nix::Error> for SyscallError {
    fn from(e: nix::Error) -> Self {
        SyscallError::Errno(e)
    }
}

fn resolve_path_at(
    pid: u32,
    dirfd: u64,
    pathname_ptr: u64,
) -> std::result::Result<FdBackedPath, SyscallError> {
    let path_buf = copy_process_path(pid, pathname_ptr)
        .with_context(|| "[monitor] Failed to read path string from the target")?;
    if path_buf.is_absolute() {
        return Ok(FdBackedPath::new(&path_buf)?);
    }
    let dir_path = if dirfd as i32 == libc::AT_FDCWD {
        get_process_cwd(pid)
    } else {
        get_process_fd_path(pid, dirfd as RawFd)
    };
    if !dir_path.is_dir() {
        return Err(SyscallError::Errno(Errno::ENOTDIR));
    }
    Ok(FdBackedPath::new(&dir_path.join(path_buf))?)
}

fn handle_path_syscall(
    req: ScmpNotifReq,
    ruleset: &RuleSet,
) -> std::result::Result<(), SyscallError> {
    match req.data.syscall.as_raw_syscall() as i64 {
        libc::SYS_chmod => {
            let path = resolve_path_at(req.pid, libc::AT_FDCWD as u64, req.data.args[0])?;
            if !ruleset.allows_path(&path, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }

            let mode = req.data.args[1] as libc::mode_t;
            return Ok(nix::sys::stat::fchmod(
                path.fd().as_raw_fd(),
                Mode::from_bits(mode).ok_or(SyscallError::Errno(Errno::EINVAL))?,
            )?);
        }
        libc::SYS_fchmodat => {
            let dirfd = req.data.args[0];
            let path = resolve_path_at(req.pid, dirfd, req.data.args[1])?;
            if !ruleset.allows_path(&path, Permissions::WRITE) {
                return Err(SyscallError::Errno(Errno::EPERM));
            }
            let mode = req.data.args[2] as libc::mode_t;
            let flags = req.data.args[3];
            if flags != 0 {
                // TODO: Support AT_SYMLNK_NOFOLLOW
                return Err(SyscallError::Errno(Errno::ENOSYS));
            }
            return Ok(nix::sys::stat::fchmodat(
                Some(dirfd as RawFd),
                path.cpath(),
                Mode::from_bits(mode).ok_or(SyscallError::Errno(Errno::EINVAL))?,
                FchmodatFlags::FollowSymlink,
            )?);
        }
        _ => {
            return Err(SyscallError::Errno(Errno::EPERM));
        }
    }
}

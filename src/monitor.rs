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
use libseccomp::{ScmpNotifReq, ScmpNotifResp, ScmpSyscall, error::SeccompErrno};
use log::{debug, error, warn};
use std::{
    collections::HashMap,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
    sync::LazyLock,
};
use strum::IntoEnumIterator;
use strum_macros::{EnumIter, IntoStaticStr};

use crate::rules::{Permissions, RuleSet};
use crate::seccomp::{
    self, PeekError, copy_process_string, get_process_cwd, monitor_seccomp_notifications,
};
use nix::{errno::Errno, unistd::Pid};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;

/// Enumeration of syscalls we should monitor, which are not covered by
/// Landlock. This list is not exhaustive yet.
#[derive(Clone, EnumIter, IntoStaticStr)]
#[strum(serialize_all = "lowercase")]
enum MonitoredSyscall {
    Chmod,
    Fchmod,
    Fchmodat,
}

static SYSCALL_TABLE: LazyLock<HashMap<i32, MonitoredSyscall>> = LazyLock::new(|| {
    let mut m = HashMap::new();
    for syscall in MonitoredSyscall::iter() {
        let name: &'static str = syscall.clone().into();
        debug!("Mapping syscall name: {}", name);
        let nr = ScmpSyscall::from_name(name)
            .expect("Invalid syscall name")
            .as_raw_syscall();
        debug!("Mapping syscall number: {}", nr);
        m.insert(nr, syscall);
    }
    m
});

/// Sets up the seccomp notification filter and returns the notification file
/// descriptor of the installed filter.
pub fn setup_seccomp_filter() -> Result<RawFd> {
    let notif_fd = seccomp::setup_seccomp_filter(SYSCALL_TABLE.keys().copied())
        .with_context(|| format!("Failed to setup seccomp filter"))?;

    Ok(notif_fd)
}

/// Starts a background thread to monitor and hadle seccomp notifications.
pub fn start_monitoring(notif_fd: OwnedFd, ruleset: RuleSet) {
    let _ = std::thread::spawn(move || {
        monitor_seccomp_notifications(notif_fd.as_fd(), |req| {
            debug!("Received seccomp notification: {:?}", req);
            let result = match handle_path_syscall(notif_fd.as_fd(), req, &ruleset) {
                Ok(errno) => errno,
                Err(e) => {
                    warn!("[monitor] Failed to handle syscall: {:?}", e);
                    Errno::EINVAL
                }
            } as i32;
            let resp = ScmpNotifResp::new(req.id, 0, -result, 0);
            match resp.respond(notif_fd.as_raw_fd()) {
                Err(e) if e.errno() == Some(SeccompErrno::EINVAL) => {
                    error!(
                        "[monitor] Failed to send seccomp response in an unexpected way: {}",
                        e
                    );
                }
                _ => {}
            }
        })
        .expect("Monitor thread failed");
    });
}

fn handle_path_syscall(
    notif_fd: BorrowedFd,
    req: ScmpNotifReq,
    ruleset: &RuleSet,
) -> Result<Errno> {
    let nr = req.data.syscall.as_raw_syscall();
    let Some(mon) = SYSCALL_TABLE.get(&nr) else {
        let resp = ScmpNotifResp::new(req.id, 0, (-libc::EPERM).into(), 0);
        if let Err(e) = resp.respond(notif_fd.as_raw_fd()) {
            warn!("[monitor] Failed to send seccomp response: {}", e);
        }
        return Ok(Errno::EPERM);
    };

    match mon {
        MonitoredSyscall::Chmod => {
            let pid = Pid::from_raw(req.pid as i32);
            let path_ptr = req.data.args[0] as usize;
            let mode = req.data.args[1] as libc::mode_t;

            let path_bytes = match copy_process_string(pid, path_ptr) {
                Ok(b) => b,
                Err(PeekError::SyscallError(errno)) => {
                    return Ok(errno);
                }
                Err(PeekError::Unexpected(e)) => {
                    return Err(e.context("[monitor] Unexpected error reading path"));
                }
            };
            let path_os = std::ffi::OsStr::from_bytes(&path_bytes);
            let mut path_buf = std::path::PathBuf::from(path_os);

            if !path_buf.is_absolute() {
                match get_process_cwd(pid) {
                    Ok(cwd) => {
                        path_buf = cwd.join(path_buf);
                    }
                    Err(PeekError::SyscallError(errno)) => {
                        return Ok(errno);
                    }
                    Err(PeekError::Unexpected(e)) => {
                        return Err(e.context("[monitor] Unexpected error reading path"));
                    }
                }
            }

            if !ruleset.allows_path(&path_buf, Permissions::WRITE) {
                return Ok(Errno::EPERM);
            }

            // Emulate chmod on behalf of the target
            let cstr = match CString::new(path_buf.as_os_str().as_bytes()) {
                Ok(c) => c,
                Err(_) => {
                    return Ok(Errno::EINVAL);
                }
            };
            let ret = unsafe { libc::chmod(cstr.as_ptr(), mode) };
            if ret == 0 {
                return Ok(Errno::from_raw(0));
            } else {
                return Ok(Errno::from_raw(-ret));
            }
        }
        _ => {
            return Ok(Errno::EPERM);
        }
    }
}

// e2e tests live under tests/ integration suite

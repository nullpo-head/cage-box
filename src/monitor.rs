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
use libseccomp::{ScmpNotifReq, ScmpNotifResp, ScmpSyscall};
use log::{debug, warn};
use std::{
    collections::HashMap,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
    sync::LazyLock,
};
use strum::IntoEnumIterator;
use strum_macros::{EnumIter, IntoStaticStr};

use crate::seccomp::{self, monitor_seccomp_notifications};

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
pub fn start_monitoring(notif_fd: OwnedFd) {
    let _ = std::thread::spawn(move || {
        monitor_seccomp_notifications(notif_fd.as_fd(), |req| {
            handle_path_syscall(notif_fd.as_fd(), req);
            debug!("Received seccomp notification: {:?}", req);
        })
        .expect("Monitor thread failed");
    });
}

fn handle_path_syscall(notif_fd: BorrowedFd, req: ScmpNotifReq) {
    // Currently, we simply deny all syscalls that are trapped.
    let resp = ScmpNotifResp::new(req.id, 0, (-libc::EPERM).into(), 0);
    if let Err(e) = resp.respond(notif_fd.as_raw_fd()) {
        warn!("[monitor] Failed to send seccomp response: {}", e);
    }
}

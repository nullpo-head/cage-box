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
use libseccomp::{ScmpAction, ScmpFilterContext, ScmpNotifReq, ScmpSyscall};
use log::{debug, warn};
use nix::errno::Errno;
use nix::sys::epoll::{Epoll, EpollCreateFlags, EpollEvent, EpollFlags};
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};

/// Sets up a seccomp filter that notifies on the specified syscalls.  Returns
/// the notification file descriptor of the installed filter.  You can handle
/// notifications by calling `monitor_seccomp_notifications` with the returned
/// fd.
pub fn setup_seccomp_filter(syscalls: impl Iterator<Item = i32>) -> Result<RawFd> {
    let mut filter =
        ScmpFilterContext::new(ScmpAction::Allow).context("Failed to create seccomp filter")?;

    for nr in syscalls {
        filter.add_rule(ScmpAction::Notify, nr).with_context(|| {
            format!(
                "Failed to add rule for nr: {nr}(name: {:?})",
                ScmpSyscall::from_raw_syscall(nr).get_name()
            )
        })?;
    }

    filter.load().context("Failed to load seccomp filter")?;
    debug!("Seccomp filter loaded.");

    Ok(filter.get_notify_fd()?)
}

/// Monitors seccomp notifications on the given `notif_fd`, invoking `handler` for each
/// received notification.
/// The function runs indefinitely until an error occurs.
///
/// # Arguments
/// * `notif_fd` - The file descriptor to monitor for seccomp notifications.
/// * `handler` - A closure that takes a `ScmpNotifReq` and handles it. This closure is expected to
///               process the notification and return a result to the process by making a ScmpNotifResp.
pub fn monitor_seccomp_notifications<F>(notif_fd: BorrowedFd, handler: F) -> Result<()>
where
    F: Fn(ScmpNotifReq),
{
    let epoll =
        Epoll::new(EpollCreateFlags::EPOLL_CLOEXEC).context("failed to create epoll instance")?;

    let event = EpollEvent::new(EpollFlags::EPOLLIN, notif_fd.as_raw_fd() as u64);
    epoll
        .add(&notif_fd, event)
        .context("failed to add notif fd to epoll")?;

    let mut events = vec![EpollEvent::new(EpollFlags::empty(), 0); 8];

    loop {
        match epoll.wait(&mut events, 100u16) {
            Ok(0) => continue,
            Ok(n) => {
                for e in events.iter().take(n) {
                    let revents = e.events();
                    debug!(
                        "epoll event flags: bits={:?} flags={:?}",
                        revents.bits(),
                        revents
                    );
                    if revents.intersects(EpollFlags::EPOLLHUP | EpollFlags::EPOLLERR) {
                        debug!("Notification fd hangup/error; exiting monitor.");
                        return Ok(());
                    }
                    if revents.contains(EpollFlags::EPOLLIN) {
                        match ScmpNotifReq::receive(notif_fd.as_raw_fd()) {
                            Ok(req) => {
                                handler(req);
                            }
                            Err(e) => {
                                warn!("[monitor] receive error after epoll_wait: {:?}", e);
                                return Ok(());
                            }
                        }
                    }
                }
            }
            Err(e) => {
                if e == Errno::EINTR {
                    continue;
                }
                warn!("[monitor] epoll wait error: {:?}", e);
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys_util::create_unix_socketpair;
    use libseccomp::ScmpNotifResp;
    use log::{debug, error};
    use nix::libc;
    use nix::sys::signal;
    use nix::unistd::{ForkResult, fork};
    use std::ffi::CString;
    use std::os::fd::AsFd;
    use std::os::unix::ffi::OsStrExt;
    use std::process::exit;
    use std::sync::mpsc;
    use std::time::Duration;
    use tempfile::NamedTempFile;

    #[test]
    fn test_chmod_is_denied() {
        let _ = env_logger::builder().is_test(true).try_init();
        let temp_file = NamedTempFile::new().unwrap();
        let (sender, receiver) = create_unix_socketpair().unwrap();
        let (tx, rx) = mpsc::channel();

        match unsafe { fork() } {
            Ok(ForkResult::Parent { child, .. }) => {
                drop(sender);
                debug!("[parent] Forked child {}", child);
                // Receive the notification FD from the child
                let notif_fd = receiver.recv_fd().unwrap().pop().unwrap();
                debug!("[parent] Received notif_fd: {}", notif_fd.as_raw_fd());
                // Signal to the child that we are ready
                receiver.ping().unwrap();

                // Monitor for notifications
                let monitor_thread = std::thread::spawn(move || {
                    debug!("[monitor] Starting monitor thread");
                    let res = monitor_seccomp_notifications(notif_fd.as_fd(), |req| {
                        if req
                            .data
                            .syscall
                            .get_name()
                            .expect("Failed to get syscall name")
                            != "chmod"
                        {
                            panic!("[monitor] Unexpected syscall: {}", req.data.syscall);
                        }
                        let resp = ScmpNotifResp::new(req.id, 0, (-libc::EPERM).into(), 0);
                        resp.respond(notif_fd.as_raw_fd())
                            .expect("Failed to respond to chmod");
                    });
                    debug!("[monitor] Monitor thread finished: {:?}", res);
                    tx.send(res).unwrap();
                });

                debug!("[parent] Waiting for child to exit");
                let status = nix::sys::wait::waitpid(child, None).unwrap();
                debug!("[parent] Child exited with status: {:?}", status);
                assert!(
                    matches!(status, nix::sys::wait::WaitStatus::Exited(_, 0)),
                    "Child should exit with 0"
                );

                debug!("[parent] Waiting for monitor thread to finish");
                match rx.recv_timeout(Duration::from_secs(5)) {
                    Ok(Ok(_)) => {
                        debug!("[parent] Monitor finished cleanly");
                    }
                    Ok(Err(e)) => {
                        panic!("[parent] Monitor thread failed: {}", e);
                    }
                    Err(_) => {
                        // Kill child if it's still alive
                        let _ = signal::kill(child, signal::Signal::SIGKILL);
                        panic!("[parent] Test timed out");
                    }
                }
                monitor_thread.join().unwrap();
            }
            Ok(ForkResult::Child) => {
                drop(receiver);
                debug!("[child] Child process started");

                let chmod_nr = ScmpSyscall::from_name("chmod")
                    .expect("Failed to get chmod syscall")
                    .as_raw_syscall();
                let notif_fd = setup_seccomp_filter([chmod_nr].iter().copied()).unwrap();
                debug!("[child] Seccomp filter set up, notif_fd: {}", notif_fd);

                sender.send_fd(notif_fd).unwrap();
                debug!("[child] Sent notif_fd to parent");
                // Wait for the parent to be ready
                sender.pong().unwrap();
                debug!("[child] Received go-ahead from parent");

                // Attempt to call chmod, which should be trapped
                debug!("[child] Attempting to call chmod");
                let path = CString::new(temp_file.path().as_os_str().as_bytes()).unwrap();
                let result = unsafe { libc::chmod(path.as_ptr(), 0o777) };
                debug!("[child] chmod result: {}", result);

                // We cannot use assert family to propagate error to the parent
                if result != -1 {
                    error!("[child] chmod should have been blocked");
                    exit(1);
                }
                let errno = Errno::last_raw();
                if errno != libc::EPERM {
                    error!("[child] chmod should fail with EPERM, but with {errno:?}");
                    exit(1);
                }
                exit(0);
            }
            Err(_) => {
                panic!("Fork failed");
            }
        }
    }
}

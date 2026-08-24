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
use anyhow::{Context, Result, anyhow};
use libseccomp::error::{SeccompErrno, SeccompError};
use libseccomp::{
    ScmpAction, ScmpFilterContext, ScmpNotifReq, ScmpNotifResp, ScmpNotifRespFlags, ScmpSyscall,
};
use log::{debug, trace, warn};
use nix::errno::Errno;
use nix::ioctl_write_ptr;
use nix::sys::epoll::{Epoll, EpollCreateFlags, EpollEvent, EpollFlags};
use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use thiserror::Error;

use nix::sys::uio::{RemoteIoVec, process_vm_readv};
use nix::unistd::Pid;
use std::io::IoSliceMut;

/// Errors while peeking into a target process (reading memory, etc.).
#[derive(Debug, Error)]
pub enum PeekError {
    /// Expected runtime error to propagate as a syscall error
    /// (e.g., invalid user pointer EFAULT/EINVAL, permission EACCES/EPERM).
    #[error("Syscall error: {0}")]
    SyscallError(Errno),
    #[error("Cannot read or write the memory of pid {0}")]
    ProcessMemoryDenied(u32),
    /// Unrecoverable internal error that likely indicates a bug or unexpected environment.
    #[error(transparent)]
    Unexpected(#[from] anyhow::Error),
}

/// Copies a null-terminated string from another process's address space.
/// The returned buffer excludes the terminating NUL byte.
///
/// The function imposes a maximum length limit (4096 bytes) to avoid
/// unbounded reads.
pub fn copy_process_string(pid: u32, remote_addr: u64) -> std::result::Result<Vec<u8>, PeekError> {
    const MAX_LEN: usize = 4096; // an arbitrary sanity limit
    const CHUNK: usize = 256;
    let remote_addr = remote_addr as usize;

    let mut out = Vec::new();
    let mut offset = 0;

    while out.len() < MAX_LEN {
        let read_len = CHUNK.min(MAX_LEN - out.len());
        let mut buf = vec![0u8; read_len];

        let mut local = [IoSliceMut::new(&mut buf)];
        let remote = [RemoteIoVec {
            base: remote_addr.saturating_add(offset),
            len: read_len,
        }];

        let nread = process_vm_readv(Pid::from_raw(pid as i32), &mut local, &remote).map_err(
            |e| match e {
                Errno::EPERM => PeekError::ProcessMemoryDenied(pid),
                // ESRCH means the process doesn't exist. Let the caller stop syscall handling with EINVAL.
                Errno::ESRCH => PeekError::SyscallError(Errno::EINVAL),
                _ => PeekError::SyscallError(e),
            },
        )?;

        // Truncate buf to the actual amount read
        let got = &buf[..nread.min(buf.len())];
        if let Some(pos) = got.iter().position(|&c| c == 0) {
            out.extend_from_slice(&got[..pos]);
            return Ok(out);
        } else {
            out.extend_from_slice(got);
            offset = offset.saturating_add(got.len());
        }
    }

    Err(PeekError::SyscallError(Errno::ENAMETOOLONG))
}

/// Copies a path from another process's address space.
pub fn copy_process_path(pid: u32, remote_addr: u64) -> std::result::Result<PathBuf, PeekError> {
    let bytes = copy_process_string(pid, remote_addr)?;
    Ok(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
}

/// Copies a fixed-size buffer from another process's address space.
pub fn copy_process_bytes(
    pid: u32,
    remote_addr: u64,
    len: usize,
) -> std::result::Result<Vec<u8>, PeekError> {
    if len == 0 {
        return Ok(Vec::new());
    }

    let mut out = vec![0u8; len];
    let mut total = 0usize;
    let remote_start = remote_addr as usize;

    while total < len {
        let base = remote_start
            .checked_add(total)
            .ok_or_else(|| PeekError::SyscallError(Errno::EFAULT))?;
        let mut local = [IoSliceMut::new(&mut out[total..])];
        let remote = [RemoteIoVec {
            base,
            len: len - total,
        }];

        let nread = process_vm_readv(Pid::from_raw(pid as i32), &mut local, &remote).map_err(
            |e| match e {
                Errno::EPERM => PeekError::ProcessMemoryDenied(pid),
                Errno::ESRCH => PeekError::SyscallError(Errno::EINVAL),
                other => PeekError::SyscallError(other),
            },
        )?;

        if nread == 0 {
            return Err(PeekError::SyscallError(Errno::EFAULT));
        }

        total = total
            .checked_add(nread.min(len - total))
            .ok_or_else(|| PeekError::SyscallError(Errno::EFAULT))?;
    }

    Ok(out)
}

/// Copies a plain-old-data struct from another process's memory.
///
/// T must be an AnyBitPattern + Copy so that any bit-pattern is valid and we can
/// safely materialize it by value from raw bytes.
pub fn copy_process_struct<T: bytemuck::AnyBitPattern + Copy>(
    pid: u32,
    remote_addr: u64,
) -> std::result::Result<T, PeekError> {
    use std::mem::{size_of, zeroed};
    let len = size_of::<T>();
    if len == 0 {
        // SAFETY: T is AnyBitPattern, so all bit patterns (including zero) are valid.
        return Ok(unsafe { zeroed::<T>() });
    }

    let buf = copy_process_bytes(pid, remote_addr, len)?;

    // SAFETY: T is AnyBitPattern; from_bytes returns &T with correct layout.
    let val_ref: &T = bytemuck::from_bytes(&buf);
    Ok(*val_ref)
}

/// A handle to the target process. It allows to write to the process memory
/// while guaranteeing the target process is still the original one.
pub struct ProcessMemory(File);

impl ProcessMemory {
    /// Opens the memory of the given process.
    pub fn open(pid: u32) -> std::result::Result<Self, PeekError> {
        let path = format!("/proc/{}/mem", pid);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => PeekError::SyscallError(Errno::EINVAL),
                std::io::ErrorKind::PermissionDenied => PeekError::ProcessMemoryDenied(pid),
                _ => PeekError::Unexpected(anyhow!(e).context(format!("Opening {} failed", path))),
            })?;
        Ok(ProcessMemory(file))
    }

    /// Writes data to the target process memory at the given address.
    pub fn write_bytes(&mut self, addr: u64, data: &[u8]) -> std::result::Result<(), PeekError> {
        let mut written = 0;
        while written < data.len() {
            let n = match nix::sys::uio::pwrite(
                &self.0,
                &data[written..],
                (addr + written as u64) as i64,
            ) {
                Ok(n) => n,
                Err(e) => match e {
                    Errno::EFAULT | Errno::EINVAL => return Err(PeekError::SyscallError(e)),
                    Errno::EAGAIN | Errno::EINTR => continue, // retry
                    _ => return Err(PeekError::Unexpected(anyhow!(e).context("pwrite failed"))),
                },
            };
            written += n;
        }
        Ok(())
    }

    pub fn write<T: bytemuck::NoUninit>(
        &mut self,
        addr: u64,
        value: &T,
    ) -> std::result::Result<(), PeekError> {
        self.write_bytes(addr, bytemuck::bytes_of(value))
    }
}

/// Returns the working directory of the process with the given PID.
pub fn get_process_cwd(pid: u32) -> PathBuf {
    PathBuf::from(format!("/proc/{}/cwd", pid))
}

/// Returns the canonical, symlink-resolved path for `/proc/<pid>/fd/<fd>`.
/// This is used to determine the real target path of a file descriptor owned by `pid`.
pub fn get_process_fd_path(pid: u32, fd: RawFd) -> PathBuf {
    PathBuf::from(format!("/proc/{}/fd/{}", pid, fd))
}

/// Returns the thread group ID (TGID) of the process with the given TID.
pub fn get_process_tgid(tid: u32) -> std::result::Result<u32, PeekError> {
    let status_path = format!("/proc/{}/status", tid);
    let status = std::fs::read_to_string(&status_path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => PeekError::SyscallError(Errno::EINVAL),
        _ => PeekError::Unexpected(anyhow!(e).context(format!("Reading {} failed", status_path))),
    })?;

    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:") {
            return rest.trim().parse::<u32>().map_err(|e| {
                PeekError::Unexpected(anyhow!(e).context("failed to parse Tgid from status"))
            });
        }
    }
    Err(PeekError::Unexpected(anyhow!(
        "Tgid entry missing in {}",
        status_path
    )))
}

/// Credentials for a process reported by `/proc/<pid>/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessCredentials {
    pub real_uid: u32,
    pub effective_uid: u32,
    pub saved_uid: u32,
    pub real_gid: u32,
    pub effective_gid: u32,
    pub saved_gid: u32,
}

pub fn get_process_credentials(pid: u32) -> std::result::Result<ProcessCredentials, PeekError> {
    let status_path = format!("/proc/{}/status", pid);
    let status = match std::fs::read_to_string(&status_path) {
        Ok(s) => s,
        Err(e) => match e.kind() {
            std::io::ErrorKind::NotFound => return Err(PeekError::SyscallError(Errno::EINVAL)),
            std::io::ErrorKind::PermissionDenied => {
                return Err(PeekError::Unexpected(anyhow!(
                    "Permission denied reading {}",
                    status_path
                )));
            }
            _ => {
                return Err(PeekError::Unexpected(
                    anyhow!(e).context(format!("Reading {} failed", status_path)),
                ));
            }
        },
    };

    let mut uids: Option<(u32, u32, u32)> = None;
    let mut gids: Option<(u32, u32, u32)> = None;

    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let (real, effective, saved) = parse_ids(rest, "uid")?;
            uids = Some((real, effective, saved));
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            let (real, effective, saved) = parse_ids(rest, "gid")?;
            gids = Some((real, effective, saved));
        }

        if uids.is_some() && gids.is_some() {
            break;
        }
    }

    let (real_uid, effective_uid, saved_uid) =
        uids.with_context(|| format!("Uid entry missing in {}", status_path))?;
    let (real_gid, effective_gid, saved_gid) =
        gids.with_context(|| format!("Gid entry missing in {}", status_path))?;

    Ok(ProcessCredentials {
        real_uid,
        effective_uid,
        saved_uid,
        real_gid,
        effective_gid,
        saved_gid,
    })
}

fn parse_ids(line: &str, kind: &str) -> Result<(u32, u32, u32)> {
    let mut fields = line.split_whitespace();
    let real = fields
        .next()
        .with_context(|| format!("missing real {} in status entry", kind))?
        .parse::<u32>()
        .with_context(|| format!("failed to parse real {} from status entry", kind))?;
    let effective = fields
        .next()
        .with_context(|| format!("missing effective {} in status entry", kind))?
        .parse::<u32>()
        .with_context(|| format!("failed to parse effective {} from status entry", kind))?;
    let saved = fields
        .next()
        .with_context(|| format!("missing saved {} in status entry", kind))?
        .parse::<u32>()
        .with_context(|| format!("failed to parse saved {} from status entry", kind))?;
    Ok((real, effective, saved))
}

/// Sets up a seccomp filter with explicit actions per syscall and returns the
/// notification file descriptor of the installed filter.
pub fn setup_seccomp_filter_with_actions(
    rules: impl Iterator<Item = (i32, ScmpAction)>,
) -> Result<RawFd> {
    let mut filter =
        ScmpFilterContext::new(ScmpAction::Allow).context("Failed to create seccomp filter")?;

    for (nr, action) in rules {
        filter.add_rule(action, nr).with_context(|| {
            format!(
                "Failed to add rule for nr: {nr}(name: {:?}, action: {:?})",
                ScmpSyscall::from_raw_syscall(nr).get_name(),
                action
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
    monitor_seccomp_notifications_with_receiver(notif_fd, handler, ScmpNotifReq::receive)
}

fn monitor_seccomp_notifications_with_receiver<F, R>(
    notif_fd: BorrowedFd,
    handler: F,
    mut receive: R,
) -> Result<()>
where
    F: Fn(ScmpNotifReq),
    R: FnMut(RawFd) -> std::result::Result<ScmpNotifReq, SeccompError>,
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
                        match receive(notif_fd.as_raw_fd()) {
                            Ok(req) => {
                                handler(req);
                            }
                            Err(e) if e.errno() == Some(SeccompErrno::ECANCELED) => {
                                // A notified task can die after epoll reports EPOLLIN but
                                // before NOTIF_RECV dequeues its request. The kernel returns
                                // ENOENT for this race, which libseccomp maps to ECANCELED.
                                // The listener remains usable, so wait for the next request.
                                trace!("[monitor] notification was canceled before receive");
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

// Defined in linux/seccomp.h
const SECCOMP_IOC_MAGIC: u8 = b'!';
const SECCOMP_IOCTL_NOTIF_ADDFD_MODE: u8 = 3;
ioctl_write_ptr!(
    seccomp_notif_addfd,
    SECCOMP_IOC_MAGIC,
    SECCOMP_IOCTL_NOTIF_ADDFD_MODE,
    libseccomp_sys::seccomp_notif_addfd
);

pub fn addfd_and_respond(
    notif_fd: BorrowedFd,
    request_id: u64,
    fd: BorrowedFd,
    open_flags: u32,
) -> nix::Result<libc::c_int> {
    let addfd = libseccomp_sys::seccomp_notif_addfd {
        id: request_id,
        flags: libseccomp_sys::SECCOMP_ADDFD_FLAG_SEND,
        srcfd: fd.as_raw_fd() as u32,
        newfd: 0,
        newfd_flags: open_flags,
    };
    // SAFETY: both borrowed FDs remain valid during the ioctl, and `addfd` is a
    // fully initialized value that the kernel only reads during this call.
    unsafe { seccomp_notif_addfd(notif_fd.as_raw_fd(), &addfd) }
}

/// Injects `fd` into a specific file descriptor number in the notified target.
///
/// The caller must send a seccomp response separately after this succeeds.
pub fn addfd_to_target(
    notif_fd: BorrowedFd,
    request_id: u64,
    fd: BorrowedFd,
    target_fd: RawFd,
    fd_flags: u32,
) -> nix::Result<libc::c_int> {
    let addfd = libseccomp_sys::seccomp_notif_addfd {
        id: request_id,
        flags: libseccomp_sys::SECCOMP_ADDFD_FLAG_SETFD,
        srcfd: fd.as_raw_fd() as u32,
        newfd: target_fd as u32,
        newfd_flags: fd_flags,
    };
    // SAFETY: notif_fd and fd are borrowed valid file descriptors for the
    // duration of the call, and addfd points to an initialized kernel ABI struct.
    unsafe { seccomp_notif_addfd(notif_fd.as_raw_fd(), &addfd) }
}

/// Lets a notified syscall continue in the target process.
pub fn continue_notified_syscall(notif_fd: BorrowedFd, request_id: u64) -> Result<()> {
    ScmpNotifResp::new_continue(request_id, ScmpNotifRespFlags::empty())
        .respond(notif_fd.as_raw_fd())
        .context("failed to continue notified syscall")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys_util::create_unix_socketpair;
    use libseccomp::ScmpNotifResp;
    use log::{debug, error};
    use nix::sys::signal;
    use nix::sys::wait::{WaitStatus, waitpid};
    use nix::unistd::{ForkResult, fork, getpid};
    use nix::{libc, unistd};
    use std::ffi::CString;
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::process::exit;
    use std::sync::mpsc;
    use std::time::Duration;
    use tempfile::NamedTempFile;

    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, bytemuck::AnyBitPattern)]
    struct SimpleStruct {
        a: u32,
        b: u64,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, bytemuck::AnyBitPattern)]
    struct ZeroSized;

    #[test]
    fn test_copy_process_string_success() {
        let _ = env_logger::builder().is_test(true).try_init();

        let s = CString::new("/tmp/hello-world").unwrap();
        let ptr = s.as_ptr() as u64;
        let pid = getpid();

        // Safety: s lives in this scope, so ptr remains valid for the call
        let bytes = copy_process_string(pid.as_raw() as u32, ptr).expect("should copy from self");
        assert_eq!(bytes, b"/tmp/hello-world");
    }

    #[test]
    fn test_copy_process_string_fault_address() {
        let _ = env_logger::builder().is_test(true).try_init();

        let res = copy_process_string(getpid().as_raw() as u32, 1);
        match res {
            Err(PeekError::SyscallError(Errno::EFAULT)) => {}
            other => panic!("expected EFAULT, got: {:?}", other),
        }
    }

    #[test]
    fn test_copy_process_string_nonexistent_pid() {
        let _ = env_logger::builder().is_test(true).try_init();

        let s = CString::new("/etc/passwd").unwrap();
        let res = copy_process_string(999_999, s.as_ptr() as u64);
        match res {
            Err(PeekError::SyscallError(Errno::EINVAL)) => {}
            other => panic!("expected EINVAL for nonexistent pid, got: {:?}", other),
        }
    }

    // Attempt to trigger a permission error by reading from a likely-protected PID (1).
    // On some systems this may behave differently; this test validates we map it to UnexpectedError.
    #[test]
    fn test_copy_process_string_perm_error_like() {
        let _ = env_logger::builder().is_test(true).try_init();
        // Address value shouldn't matter if permission is denied early by kernel
        let res = copy_process_string(1, 1);
        match res {
            Err(PeekError::ProcessMemoryDenied(_)) => {}
            other => panic!(
                "expected ProcessMemoryDenied for perm-like error, got: {:?}",
                other
            ),
        }
    }

    #[test]
    fn test_copy_process_struct_success() {
        let _ = env_logger::builder().is_test(true).try_init();

        let pid = getpid().as_raw() as u32;
        let s = SimpleStruct {
            a: 0x11223344,
            b: 0x5566778899AABBCC,
        };
        let ptr = &s as *const SimpleStruct as u64;

        let got: SimpleStruct = copy_process_struct(pid, ptr).expect("copy struct");
        assert_eq!(got, s);
    }

    #[test]
    fn test_copy_process_struct_fault_address() {
        let _ = env_logger::builder().is_test(true).try_init();

        let pid = getpid().as_raw() as u32;
        let res = copy_process_struct::<SimpleStruct>(pid, 1);
        match res {
            Err(PeekError::SyscallError(Errno::EFAULT)) => {}
            other => panic!("expected EFAULT, got {other:?}"),
        }
    }

    #[test]
    fn test_copy_process_struct_nonexistent_pid() {
        let _ = env_logger::builder().is_test(true).try_init();

        let s = SimpleStruct { a: 1, b: 2 };
        let ptr = &s as *const SimpleStruct as u64;
        let res = copy_process_struct::<SimpleStruct>(999_999, ptr);
        match res {
            Err(PeekError::SyscallError(Errno::EINVAL)) => {}
            other => panic!("expected EINVAL, got {other:?}"),
        }
    }

    #[test]
    fn test_copy_process_struct_zero_sized() {
        let pid = getpid().as_raw() as u32;
        let z = ZeroSized;
        let ptr = &z as *const ZeroSized as u64;

        let got: ZeroSized = copy_process_struct(pid, ptr).expect("copy zero sized");
        assert_eq!(got, z);
    }

    #[test]
    fn test_copy_process_bytes_success() {
        let pid = getpid().as_raw() as u32;
        let data = *b"copy-process-bytes";
        let ptr = data.as_ptr() as u64;

        let got = copy_process_bytes(pid, ptr, data.len()).expect("copy bytes");
        assert_eq!(got.as_slice(), &data);
    }

    #[test]
    fn test_copy_process_bytes_zero_length() {
        let pid = getpid().as_raw() as u32;
        let result = copy_process_bytes(pid, 0, 0).expect("zero length");
        assert!(result.is_empty());
    }

    #[test]
    fn test_copy_process_bytes_fault_address() {
        let pid = getpid().as_raw() as u32;
        let res = copy_process_bytes(pid, 1, 4);
        match res {
            Err(PeekError::SyscallError(Errno::EFAULT)) => {}
            other => panic!("expected EFAULT, got: {:?}", other),
        }
    }

    #[test]
    fn test_copy_process_bytes_nonexistent_pid() {
        let data = *b"copy";
        let ptr = data.as_ptr() as u64;
        let res = copy_process_bytes(999_999, ptr, data.len());
        match res {
            Err(PeekError::SyscallError(Errno::EINVAL)) => {}
            other => panic!("expected EINVAL, got: {:?}", other),
        }
    }

    #[test]
    fn test_copy_process_bytes_address_overflow() {
        let pid = getpid().as_raw() as u32;
        let res = copy_process_bytes(pid, u64::MAX - 1, 8);
        match res {
            Err(PeekError::SyscallError(Errno::EFAULT)) => {}
            other => panic!("expected EFAULT due to overflow, got: {:?}", other),
        }
    }

    #[test]
    fn process_memory_write_updates_file() {
        let pid = getpid().as_raw() as u32;
        let mut memory = ProcessMemory::open(pid).expect("open process memory");
        let mut buf = [0u8; 5];
        let addr = buf.as_mut_ptr() as u64;

        memory
            .write(addr, b"hello")
            .expect("write into process memory");

        assert_eq!(&buf, b"hello");
    }

    #[test]
    fn process_memory_write_returns_syscall_error_on_invalid_offset() {
        let pid = getpid().as_raw() as u32;
        let mut memory = ProcessMemory::open(pid).expect("open process memory");

        match memory.write(u64::MAX, b"x").unwrap_err() {
            PeekError::SyscallError(errno) => {
                assert_eq!(errno, Errno::EINVAL);
            }
            other => panic!("expected SyscallError(EINVAL), got {other:?}"),
        }
    }

    #[test]
    fn process_memory_write_returns_unexpected_on_write_failure() {
        let pid = getpid().as_raw() as u32;
        let named = NamedTempFile::new().unwrap();
        let mut memory = ProcessMemory::open(pid).expect("open process memory");
        // Open a file in read-only mode so writes will fail
        memory.0 = File::open(named.path()).unwrap();

        match memory.write(0, b"hi").unwrap_err() {
            PeekError::Unexpected(_) => {}
            other => panic!("expected Unexpected error, got {other:?}"),
        }
    }

    #[test]
    fn test_copy_process_string_enametoolong_long_string() {
        let _ = env_logger::builder().is_test(true).try_init();

        // Build a long string that exceeds the MAX_LEN used by copy_process_string (4096)
        let long_bytes = vec![b'a'; 5000];
        let s = CString::new(long_bytes).unwrap();
        let ptr = s.as_ptr() as u64;

        let res = copy_process_string(getpid().as_raw() as u32, ptr);
        match res {
            Err(PeekError::SyscallError(Errno::ENAMETOOLONG)) => {}
            other => panic!("expected ENAMETOOLONG, got: {:?}", other),
        }
    }

    #[test]
    fn test_copy_process_string_enametoolong_exact_limit() {
        let _ = env_logger::builder().is_test(true).try_init();

        // Exactly MAX_LEN bytes without a NUL within the first MAX_LEN
        let exact_bytes = vec![b'a'; 4096];
        let s = CString::new(exact_bytes).unwrap();
        let ptr = s.as_ptr() as u64;

        let res = copy_process_string(getpid().as_raw() as u32, ptr);
        match res {
            Err(PeekError::SyscallError(Errno::ENAMETOOLONG)) => {}
            other => panic!("expected ENAMETOOLONG at exact limit, got: {:?}", other),
        }
    }

    #[test]
    fn test_chmod_is_denied() {
        assert_chmod_is_denied(false);
    }

    #[test]
    fn monitor_retries_canceled_receive() {
        assert_chmod_is_denied(true);
    }

    fn assert_chmod_is_denied(inject_canceled_receive: bool) {
        let _ = env_logger::builder().is_test(true).try_init();
        let temp_file = NamedTempFile::new().unwrap();
        let (sender, receiver) = create_unix_socketpair().unwrap();
        let (tx, rx) = mpsc::channel();

        // SAFETY: fork() is safe in this test as it is single-threaded.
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
                    let mut inject_canceled_receive = inject_canceled_receive;
                    let res = monitor_seccomp_notifications_with_receiver(
                        notif_fd.as_fd(),
                        |req| {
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
                        },
                        |fd| {
                            if std::mem::take(&mut inject_canceled_receive) {
                                // Libseccomp maps failures from NOTIF_RECV to ECANCELED.
                                // An invalid FD deterministically produces that error so the
                                // test can exercise the same branch as a canceled request.
                                ScmpNotifReq::receive(-1)
                            } else {
                                ScmpNotifReq::receive(fd)
                            }
                        },
                    );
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
                let notif_fd =
                    setup_seccomp_filter_with_actions([(chmod_nr, ScmpAction::Notify)].into_iter())
                        .unwrap();
                debug!("[child] Seccomp filter set up, notif_fd: {}", notif_fd);

                sender.send_fd(notif_fd).unwrap();
                debug!("[child] Sent notif_fd to parent");
                // Wait for the parent to be ready
                sender.pong().unwrap();
                debug!("[child] Received go-ahead from parent");

                // Attempt to call chmod, which should be trapped
                debug!("[child] Attempting to call chmod");
                let path = CString::new(temp_file.path().as_os_str().as_bytes()).unwrap();
                // SAFETY: Calling chmod is safe in this test.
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

    #[test]
    fn process_credentials_match_self() {
        let pid = std::process::id();
        let creds = get_process_credentials(pid).unwrap();

        assert_eq!(creds.real_uid, unistd::getuid().as_raw());
        assert_eq!(creds.effective_uid, unistd::geteuid().as_raw());
        assert_eq!(creds.saved_uid, unistd::getresuid().unwrap().saved.as_raw());
        assert_eq!(creds.real_gid, unistd::getgid().as_raw());
        assert_eq!(creds.effective_gid, unistd::getegid().as_raw());
        assert_eq!(creds.saved_gid, unistd::getresgid().unwrap().saved.as_raw());
    }

    #[test]
    fn process_credentials_nonexistent_pid() {
        let res = get_process_credentials(999_999);
        match res {
            Err(PeekError::SyscallError(Errno::EINVAL)) => {}
            other => panic!("expected EINVAL for nonexistent pid, got: {:?}", other),
        }
    }

    #[test]
    fn addfd_and_respond_injects_fd_and_sets_flags() {
        let _ = env_logger::builder().is_test(true).try_init();

        const CONTENTS: &[u8] = b"hello-from-addfd";
        let mut temp = NamedTempFile::new().unwrap();
        temp.write_all(CONTENTS).unwrap();

        let (sender, receiver) = create_unix_socketpair().unwrap();
        let (msg_r, msg_w) = unistd::pipe().unwrap();

        // SAFETY: fork() is safe in this test as it is single-threaded.
        match unsafe { fork() } {
            Ok(ForkResult::Parent { child, .. }) => {
                drop(sender);
                drop(msg_w);
                let notif_fd = receiver.recv_fd().unwrap().pop().unwrap();
                receiver.ping().unwrap();

                let req = ScmpNotifReq::receive(notif_fd.as_raw_fd())
                    .expect("parent receive seccomp notif");
                assert_eq!(req.data.syscall.get_name().unwrap().as_str(), "openat");
                let file_to_inject = File::open(temp.path()).expect("open temp file for injection");

                let injected_fd = addfd_and_respond(
                    notif_fd.as_fd(),
                    req.id,
                    file_to_inject.as_fd(),
                    libc::O_CLOEXEC as u32,
                )
                .expect("addfd ioctl");
                assert!(injected_fd >= 0);

                // Read child's report from the message pipe.
                let mut msg = [0u8; 64];
                let n = unistd::read(msg_r.as_raw_fd(), &mut msg).unwrap();
                let trimmed = std::str::from_utf8(&msg[..n]).unwrap().trim();
                drop(msg_r);

                let status = waitpid(child, None).expect("waitpid child");
                assert!(
                    matches!(status, WaitStatus::Exited(_, 0)),
                    "child exit status {status:?}"
                );

                if let Some(rest) = trimmed.strip_prefix("ok ") {
                    let child_fd: i32 = rest.parse().expect("parse child fd");
                    assert_eq!(
                        child_fd, injected_fd,
                        "returned fd from addfd should match child's fd"
                    );
                } else {
                    panic!("child reported failure: {trimmed}");
                }
            }
            Ok(ForkResult::Child) => {
                drop(receiver);
                drop(msg_r);

                let openat_nr = ScmpSyscall::from_name("openat")
                    .expect("get openat number")
                    .as_raw_syscall();
                let notif_fd = setup_seccomp_filter_with_actions(
                    [(openat_nr, ScmpAction::Notify)].into_iter(),
                )
                .unwrap();
                if let Err(e) = sender.send_fd(notif_fd) {
                    let msg = format!("err sendfd {e}");
                    let _ = unistd::write(&msg_w, msg.as_bytes());
                    exit(1);
                }
                sender.pong().unwrap();

                let path = CString::new(temp.path().as_os_str().as_bytes()).unwrap();
                // SAFETY: Calling openat via syscall is safe in this test.
                let fd = unsafe {
                    libc::syscall(
                        libc::SYS_openat,
                        libc::AT_FDCWD,
                        path.as_ptr(),
                        libc::O_RDONLY,
                    ) as libc::c_int
                };
                if fd < 0 {
                    let msg = format!("err openat {}", Errno::last_raw());
                    let _ = unistd::write(&msg_w, msg.as_bytes());
                    exit(1);
                }

                // SAFETY: Calling fcntl is safe in this test.
                let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                if fd_flags & libc::FD_CLOEXEC == 0 {
                    let _ = unistd::write(&msg_w, b"err nocloexec");
                    // SAFETY: Closing the FD is safe.
                    unsafe {
                        libc::close(fd);
                    }
                    exit(2);
                }

                let mut buf = [0u8; 64];
                // SAFETY: Reading from the FD into the buffer is safe.
                let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                if n < 0 {
                    let msg = format!("err read {}", Errno::last_raw());
                    let _ = unistd::write(&msg_w, msg.as_bytes());
                    // SAFETY: Closing the FD is safe.
                    unsafe {
                        libc::close(fd);
                    }
                    exit(3);
                }
                let read_back = &buf[..n as usize];
                if read_back != CONTENTS {
                    let msg = format!("err content {:?}", read_back);
                    let _ = unistd::write(&msg_w, msg.as_bytes());
                    // SAFETY: Closing the FD is safe.
                    unsafe {
                        libc::close(fd);
                    }
                    exit(4);
                }

                let msg = format!("ok {}", fd);
                let _ = unistd::write(&msg_w, msg.as_bytes());
                // SAFETY: Closing the FD is safe.
                unsafe {
                    libc::close(fd);
                }
                drop(msg_w);
                exit(0);
            }
            Err(_) => panic!("fork failed"),
        }
    }
}

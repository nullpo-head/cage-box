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

use anyhow::{Context, Result, bail};
use nix::cmsg_space;
use nix::sys::socket::{
    AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType, recvmsg,
    sendmsg, socketpair,
};
use nix::unistd;
use std::io::{IoSlice, IoSliceMut};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::io::RawFd;

/// Small wrapper around one end of a unix socketpair that provides
/// convenience operations for sending/receiving a FD and
/// a simple IPC synchronization mechanism
pub struct UnixSocket {
    fd: OwnedFd,
}

impl UnixSocket {
    /// Send a signal for the other socket pair that waits by `pong()`
    pub fn ping(&self) -> Result<()> {
        let buf = [0u8];
        unistd::write(&self.fd, &buf).with_context(|| "failed to write sync byte")?;
        Ok(())
    }

    /// Receive a signal from the other socket pair that sent `ping()`
    pub fn pong(&self) -> Result<()> {
        let mut buf = [0u8];
        let n = unistd::read(self.fd.as_raw_fd(), &mut buf)
            .with_context(|| "failed to read sync byte")?;
        if n == 0 {
            bail!("peer closed socket while waiting for sync");
        }
        Ok(())
    }

    /// Send one file descriptor to the peer using SCM_RIGHTS.
    pub fn send_fd(&self, fd_to_send: RawFd) -> Result<()> {
        let iov = [IoSlice::new(&[0u8])];
        let fds = [fd_to_send];
        let cmsg = [ControlMessage::ScmRights(&fds)];
        sendmsg::<()>(self.fd.as_raw_fd(), &iov, &cmsg, MsgFlags::empty(), None)
            .with_context(|| "sendmsg failed to send FD")?;
        Ok(())
    }

    /// Receive a single file descriptor sent by the peer.
    pub fn recv_fd(&self) -> Result<Vec<OwnedFd>> {
        let mut buf = [0u8; 1];
        let mut iov = [IoSliceMut::new(&mut buf)];
        let mut cmsg_space = cmsg_space!([RawFd; 1]);

        let msg = recvmsg::<()>(
            self.fd.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg_space),
            MsgFlags::empty(),
        )
        .with_context(|| "recvmsg failed while receiving FD")?;

        match msg.cmsgs()?.into_iter().next() {
            Some(ControlMessageOwned::ScmRights(fds)) => {
                if !fds.is_empty() {
                    unsafe {
                        // SAFETY: FDs sent by SCM_RIGHTS are valid and not owned by anyone
                        return Ok(fds.into_iter().map(|fd| OwnedFd::from_raw_fd(fd)).collect());
                    }
                }
            }
            _ => bail!("Expected SCM_RIGHTS control message"),
        }

        bail!("no fd received in control message");
    }
}

/// Create a connected unix socketpair and return the two ends as `UnixSocket`.
pub fn create_unix_socketpair() -> Result<(UnixSocket, UnixSocket)> {
    let (a, b) = socketpair(
        AddressFamily::Unix,
        SockType::Stream,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .with_context(|| "failed to create socketpair for unix socket wrapper")?;
    Ok((UnixSocket { fd: a }, UnixSocket { fd: b }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;
    use tempfile::NamedTempFile;

    #[test]
    fn send_and_receive_fd_roundtrip() {
        let (s, r) = create_unix_socketpair().unwrap();

        let tmp = NamedTempFile::new().unwrap();
        let fd = tmp.as_file().as_raw_fd();

        s.send_fd(fd).unwrap();

        let recv_fd = r.recv_fd().unwrap().pop().unwrap();

        let meta_sent = std::fs::metadata(tmp.path()).unwrap();
        let meta_recv =
            std::fs::metadata(format!("/proc/self/fd/{}", recv_fd.as_raw_fd())).unwrap();

        assert_eq!(meta_sent.ino(), meta_recv.ino());
    }
}

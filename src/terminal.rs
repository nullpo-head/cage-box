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
use crate::interactive::{Decision, GlobalDecision, PromptRequest, PromptResult, ProxyPrompt};
use crate::ptrace_exec::PtraceStatusReceiver;
use crate::rules::{Permissions, Rule};
use anyhow::{Context, Result};
use log::debug;
use nix::pty::{OpenptyResult, openpty};
use nix::sys::signal::{Signal, kill};
use nix::sys::wait::WaitStatus;
use nix::unistd::Pid;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::{
    Arc, Mutex,
    mpsc::{self, RecvTimeoutError},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Bytes read at a time while proxying terminal data.
const BUF_SIZE: usize = 8192;
/// Maximum time to wait for a partially emitted escape sequence before a prompt.
const PROMPT_ESCAPE_TIMEOUT: Duration = Duration::from_millis(40);
/// Maximum time to wait for the rest of an input escape sequence.
const PROMPT_INPUT_ESCAPE_TIMEOUT_MS: i32 = 40;
/// Maximum input bytes retained by the prompt line editor.
const MAX_PROMPT_INPUT_LEN: usize = 1024;

/// Delay before asking the target TUI to redraw after a Cage Box prompt.
const SIGWINCH_DEBOUNCE_DELAY: Duration = Duration::from_millis(10);
/// Poll timeout for the proxy loop, in milliseconds.
const POLL_TIMEOUT_MS: i32 = 50;
/// Maximum bytes accepted in one CSI sequence before discarding it.
const MAX_CSI_LEN: usize = 64;
/// Maximum bytes accepted in OSC/DCS-like string controls before discarding them.
const MAX_STRING_CONTROL_LEN: usize = 4096;
/// ECMA-48 C0 `BEL`, used as an OSC string terminator. See ECMA-48 8.3.3.
const C0_BEL: u8 = 0x07;
/// ECMA-48 C0 `BS`, backspace. See ECMA-48 8.3.5.
const C0_BS: u8 = 0x08;
/// ECMA-48 C0 `HT`, horizontal tab. See ECMA-48 8.3.60.
const C0_HT: u8 = 0x09;
/// ECMA-48 C0 `LF`, line feed. See ECMA-48 8.3.74.
const C0_LF: u8 = 0x0a;
/// ECMA-48 C0 `VT`, vertical tab. See ECMA-48 8.3.159.
const C0_VT: u8 = 0x0b;
/// ECMA-48 C0 `FF`, form feed. See ECMA-48 8.3.40.
const C0_FF: u8 = 0x0c;
/// ECMA-48 C0 `CR`, carriage return. See ECMA-48 8.3.15.
const C0_CR: u8 = 0x0d;
/// Terminal Ctrl-W, used to erase the previous word.
const CTRL_W: u8 = 0x17;
/// ECMA-48 C0 `ESC`, the 7-bit escape introducer. See ECMA-48 8.3.27.
const C0_ESC: u8 = 0x1b;
/// ASCII `DEL`, commonly emitted by the terminal's Delete/Backspace key.
const ASCII_DEL: u8 = 0x7f;
/// ECMA-48 `ST` final byte after ESC inside control strings. See ECMA-48 8.3.143.
const ST_FINAL: u8 = b'\\';
/// First byte in the ECMA-48 C1 control range. See ECMA-48 8.3.
const C1_MIN: u8 = 0x80;
/// Last byte in the ECMA-48 C1 control range. See ECMA-48 8.3.
const C1_MAX: u8 = 0x9f;
/// First byte in ECMA-48 CSI parameter bytes. See ECMA-48 5.4.
const CSI_PARAM_MIN: u8 = 0x30;
/// Last byte in ECMA-48 CSI parameter bytes. See ECMA-48 5.4.
const CSI_PARAM_MAX: u8 = 0x3f;
/// First byte in ECMA-48 final bytes. See ECMA-48 5.4.
const FINAL_BYTE_MIN: u8 = 0x40;
/// Last byte in ECMA-48 final bytes. See ECMA-48 5.4.
const FINAL_BYTE_MAX: u8 = 0x7e;
/// First printable GL byte in ISO 2022 / ECMA-48 7-bit environments.
const PRINTABLE_ASCII_MIN: u8 = 0x20;
/// Last printable GL byte in ISO 2022 / ECMA-48 7-bit environments.
const PRINTABLE_ASCII_MAX: u8 = 0x7e;
/// First UTF-8 continuation byte.
const UTF8_CONTINUATION_MIN: u8 = 0x80;
/// Last UTF-8 continuation byte.
const UTF8_CONTINUATION_MAX: u8 = 0xbf;
/// Unicode C1 controls U+0080..=U+009F use this UTF-8 lead byte.
const UTF8_C1_CONTROL_LEAD: u8 = 0xc2;
/// First high byte that is neither a raw C1 control nor UTF-8 lead byte.
const INERT_HIGH_TEXT_MIN: u8 = 0xa0;
/// First byte for a 2-byte UTF-8 sequence that cannot encode a C1 control.
const UTF8_NON_C1_TWO_BYTE_MIN: u8 = 0xc3;
/// Last byte for a 2-byte UTF-8 sequence.
const UTF8_TWO_BYTE_MAX: u8 = 0xdf;
/// First byte for a 3-byte UTF-8 sequence.
const UTF8_THREE_BYTE_MIN: u8 = 0xe0;
/// Last byte for a 3-byte UTF-8 sequence.
const UTF8_THREE_BYTE_MAX: u8 = 0xef;
/// First byte for a 4-byte UTF-8 sequence.
const UTF8_FOUR_BYTE_MIN: u8 = 0xf0;
/// Last valid first byte for a 4-byte UTF-8 sequence.
const UTF8_FOUR_BYTE_MAX: u8 = 0xf4;
/// Invalid UTF-8 high-byte range start; pass through as inert text bytes.
const NON_UTF8_HIGH_BYTE_MIN: u8 = 0xf5;
/// ESC selector for CSI, equivalent to 8-bit CSI in ECMA-48 8.3.16.
const ESC_CSI: u8 = b'[';
/// ESC selector for OSC, equivalent to 8-bit OSC in ECMA-48 8.3.89.
const ESC_OSC: u8 = b']';
/// ESC selector for DCS, equivalent to 8-bit DCS in ECMA-48 8.3.24.
const ESC_DCS: u8 = b'P';
/// ESC selector for PM, equivalent to 8-bit PM in ECMA-48 8.3.97.
const ESC_PM: u8 = b'^';
/// ESC selector for APC, equivalent to 8-bit APC in ECMA-48 8.3.2.
const ESC_APC: u8 = b'_';
/// ESC selector for SOS, equivalent to 8-bit SOS in ECMA-48 8.3.131.
const ESC_SOS: u8 = b'X';
/// ISO 2022 G0 character-set designation prefix, commonly used as `ESC ( B`.
const CHARSET_G0_PREFIX: u8 = b'(';
/// ISO 2022 G1 character-set designation prefix, commonly used as `ESC ) B`.
const CHARSET_G1_PREFIX: u8 = b')';
/// ISO 2022 G2 character-set designation prefix.
const CHARSET_G2_PREFIX: u8 = b'*';
/// ISO 2022 G3 character-set designation prefix.
const CHARSET_G3_PREFIX: u8 = b'+';
/// CSI parameter separator used throughout ECMA-48 parameter lists.
const CSI_PARAM_SEPARATOR: u8 = b';';
/// CSI sub-parameter separator used by modern terminal extensions.
const CSI_SUBPARAM_SEPARATOR: u8 = b':';
/// CSI private marker used by DEC/xterm private modes such as `?2004h`.
const CSI_PRIVATE_MARKER: u8 = b'?';
/// ECMA-48 CSI final `h`, Set Mode (`SM`). See ECMA-48 8.3.125.
const CSI_FINAL_SET_MODE: u8 = b'h';
/// ECMA-48 CSI final `l`, Reset Mode (`RM`). See ECMA-48 8.3.106.
const CSI_FINAL_RESET_MODE: u8 = b'l';
/// ECMA-48/xterm CSI final for cursor up (`CUU`).
const CSI_FINAL_CURSOR_UP: u8 = b'A';
/// ECMA-48/xterm CSI final for cursor down (`CUD`).
const CSI_FINAL_CURSOR_DOWN: u8 = b'B';
/// ECMA-48/xterm CSI final for cursor forward (`CUF`).
const CSI_FINAL_CURSOR_FORWARD: u8 = b'C';
/// ECMA-48/xterm CSI final for cursor backward (`CUB`).
const CSI_FINAL_CURSOR_BACKWARD: u8 = b'D';
/// ECMA-48/xterm CSI final for cursor next line (`CNL`).
const CSI_FINAL_CURSOR_NEXT_LINE: u8 = b'E';
/// ECMA-48/xterm CSI final for cursor previous line (`CPL`).
const CSI_FINAL_CURSOR_PREVIOUS_LINE: u8 = b'F';
/// ECMA-48/xterm CSI final for cursor horizontal absolute (`CHA`).
const CSI_FINAL_CURSOR_HORIZONTAL_ABSOLUTE: u8 = b'G';
/// ECMA-48/xterm CSI final for cursor position (`CUP`).
const CSI_FINAL_CURSOR_POSITION: u8 = b'H';
/// ECMA-48/xterm CSI final for horizontal/vertical position (`HVP`).
const CSI_FINAL_HORIZONTAL_VERTICAL_POSITION: u8 = b'f';
/// ECMA-48/xterm CSI final for erase in display (`ED`).
const CSI_FINAL_ERASE_DISPLAY: u8 = b'J';
/// ECMA-48/xterm CSI final for erase in line (`EL`).
const CSI_FINAL_ERASE_LINE: u8 = b'K';
/// ECMA-48/xterm CSI final for insert character (`ICH`).
const CSI_FINAL_INSERT_CHARACTER: u8 = b'@';
/// ECMA-48/xterm CSI final for delete character (`DCH`).
const CSI_FINAL_DELETE_CHARACTER: u8 = b'P';
/// ECMA-48/xterm CSI final for insert line (`IL`).
const CSI_FINAL_INSERT_LINE: u8 = b'L';
/// ECMA-48/xterm CSI final for delete line (`DL`).
const CSI_FINAL_DELETE_LINE: u8 = b'M';
/// ECMA-48/xterm CSI final for erase character (`ECH`).
const CSI_FINAL_ERASE_CHARACTER: u8 = b'X';
/// xterm CSI final for scroll up (`SU`).
const CSI_FINAL_SCROLL_UP: u8 = b'S';
/// xterm CSI final for scroll down (`SD`).
const CSI_FINAL_SCROLL_DOWN: u8 = b'T';
/// ECMA-48/xterm CSI final for select graphic rendition (`SGR`).
const CSI_FINAL_SELECT_GRAPHIC_RENDITION: u8 = b'm';
/// xterm CSI final for save cursor.
const CSI_FINAL_SAVE_CURSOR: u8 = b's';
/// xterm CSI final for restore cursor.
const CSI_FINAL_RESTORE_CURSOR: u8 = b'u';
/// xterm private mode parameter for cursor visibility (`CSI ? 25 h/l`).
const XTERM_PRIVATE_MODE_CURSOR_VISIBLE: &[u8] = b"25";
/// xterm private mode parameter for legacy alternate screen (`CSI ? 47 h/l`).
const XTERM_PRIVATE_MODE_ALT_SCREEN_LEGACY: &[u8] = b"47";
/// xterm private mode parameter for alternate screen buffer (`CSI ? 1047 h/l`).
const XTERM_PRIVATE_MODE_ALT_SCREEN: &[u8] = b"1047";
/// xterm private mode parameter for alternate screen plus cursor save (`CSI ? 1049 h/l`).
const XTERM_PRIVATE_MODE_ALT_SCREEN_SAVE_CURSOR: &[u8] = b"1049";
/// xterm private mode parameter for bracketed paste (`CSI ? 2004 h/l`).
const XTERM_PRIVATE_MODE_BRACKETED_PASTE: &[u8] = b"2004";
/// Sequence that enables xterm bracketed paste mode (`CSI ? 2004 h`).
const ENABLE_BRACKETED_PASTE: &[u8] = b"\x1b[?2004h";

/// Pseudoterminal file descriptors used to isolate the target terminal.
pub struct PtyPair {
    /// Pty master owned by the parent-side terminal proxy.
    pub master: OwnedFd,
    /// Pty slave used as the child process controlling terminal.
    pub slave: OwnedFd,
}

/// Open a new pseudoterminal pair.
pub fn open_pty_pair() -> Result<PtyPair> {
    let OpenptyResult { master, slave } = openpty(None, None).context("failed to open pty")?;
    Ok(PtyPair { master, slave })
}

/// Attach a pty slave as the child session controlling terminal and stdio.
pub fn setup_child_pty(slave: OwnedFd) -> Result<()> {
    nix::unistd::setsid().context("failed to create child session")?;
    let slave_fd = slave.as_raw_fd();

    // SAFETY: ioctl(TIOCSCTTY) only associates the already-open pty slave with
    // this child session as its controlling terminal.
    if unsafe { libc::ioctl(slave_fd, libc::TIOCSCTTY, 0) } != 0 {
        return Err(io::Error::last_os_error()).context("failed to set controlling tty");
    }

    for fd in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: dup2 duplicates the pty slave onto the standard descriptors
        // in the child process before exec.
        if unsafe { libc::dup2(slave_fd, fd) } < 0 {
            return Err(io::Error::last_os_error()).context("failed to dup pty slave");
        }
    }

    drop(slave);
    Ok(())
}

/// Runtime setup for a terminal-backed prompt implementation.
pub struct TerminalPromptRuntime {
    pty_pair: Option<PtyPair>,
    prompt_tx: mpsc::Sender<PromptRequest>,
    prompt_rx: mpsc::Receiver<PromptRequest>,
    global_decision: Arc<Mutex<Option<GlobalDecision>>>,
}

impl TerminalPromptRuntime {
    /// Create the pty and prompt channels needed for terminal-backed prompting.
    pub fn new() -> Result<Self> {
        let (prompt_tx, prompt_rx) = mpsc::channel();
        Ok(Self {
            pty_pair: Some(open_pty_pair()?),
            prompt_tx,
            prompt_rx,
            global_decision: Arc::new(Mutex::new(None)),
        })
    }

    /// Create the prompt handle used by interactive policy code.
    pub fn prompt(&self) -> ProxyPrompt {
        ProxyPrompt::new(self.prompt_tx.clone(), self.global_decision.clone())
    }

    /// Duplicate the pty slave used as the target's controlling terminal.
    pub fn target_tty(&self) -> Result<OwnedFd> {
        self.pty_pair
            .as_ref()
            .context("terminal prompt runtime has no pty pair")?
            .slave
            .try_clone()
            .context("failed to duplicate target tty")
    }

    /// Configure the child side of the runtime after fork and before sandbox setup.
    pub fn setup_child(&mut self) -> Result<()> {
        let pty_pair = self
            .pty_pair
            .take()
            .context("terminal prompt runtime child setup already used")?;
        drop(pty_pair.master);
        setup_child_pty(pty_pair.slave)?;
        Ok(())
    }

    /// Convert the parent side into the terminal proxy after fork.
    pub fn into_proxy(
        mut self,
        child: Pid,
        child_status: PtraceStatusReceiver,
    ) -> Result<TerminalProxy> {
        let pty_pair = self
            .pty_pair
            .take()
            .context("terminal prompt runtime parent setup already used")?;
        drop(pty_pair.slave);
        TerminalProxy::new(pty_pair.master, child, self.prompt_rx, child_status)
    }
}

/// Proxies a sandboxed pty to the real terminal while rendering trusted prompts.
pub struct TerminalProxy {
    tty: Tty,
    pty_master: File,
    child: Pid,
    child_status: PtraceStatusReceiver,
    prompt_rx: mpsc::Receiver<PromptRequest>,
    sanitizer: TerminalSanitizer,
    prompt_view: PromptView,
    tui_redraw_debouncer: TargetTuiRedrawDebouncer,
}

impl TerminalProxy {
    /// Create a terminal proxy from a pty master and prompt request channel.
    pub fn new(
        pty_master: OwnedFd,
        child: Pid,
        prompt_rx: mpsc::Receiver<PromptRequest>,
        child_status: PtraceStatusReceiver,
    ) -> Result<Self> {
        let tty = Tty::open()?;
        let pty_master = File::from(pty_master);
        let prompt_view = PromptView::new(tty.supports_color())?;
        let tui_redraw_debouncer = TargetTuiRedrawDebouncer::new(&pty_master)?;
        Ok(Self {
            tty,
            pty_master,
            child,
            child_status,
            prompt_rx,
            sanitizer: TerminalSanitizer::new(),
            prompt_view,
            tui_redraw_debouncer,
        })
    }

    /// Run the proxy loop until the child exits.
    pub fn run(mut self) -> Result<WaitStatus> {
        self.tty
            .set_raw()
            .context("failed to set terminal raw mode")?;
        self.copy_window_size_to_pty();
        self.show_session_seal()?;

        let mut child_status = None;
        let mut buf = [0u8; BUF_SIZE];

        loop {
            while let Ok(request) = self.prompt_rx.try_recv() {
                self.handle_prompt(request)?;
            }

            if child_status.is_none() {
                if let Some(status) = self.child_status.try_recv() {
                    debug!("interactive child status: {:?}", status);
                    child_status = Some(status);
                }
            }

            let tty_fd = self.tty.as_fd().as_raw_fd();
            let pty_fd = self.pty_master.as_raw_fd();
            let mut fds = [
                libc::pollfd {
                    fd: tty_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: pty_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];

            // SAFETY: poll receives a valid pointer to the fixed pollfd array.
            let poll_result =
                unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, POLL_TIMEOUT_MS) };
            if poll_result < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    self.copy_window_size_to_pty();
                    continue;
                }
                return Err(err).context("terminal proxy poll failed");
            }

            if fds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                return self.terminate_child_on_tty_close();
            }

            if fds[0].revents & libc::POLLIN != 0 {
                let n = self.tty.read(&mut buf)?;
                if n == 0 {
                    return self.terminate_child_on_tty_close();
                }
                self.pty_master.write_all(&buf[..n])?;
            }

            if fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                match read_file(&mut self.pty_master, &mut buf) {
                    Ok(0) => {
                        if let Some(status) = child_status {
                            return Ok(status);
                        }
                    }
                    Ok(n) => {
                        let out = self.sanitizer.sanitize(&buf[..n]);
                        self.tty.write_all(&out)?;
                    }
                    Err(e) if e.raw_os_error() == Some(libc::EIO) => {
                        if let Some(status) = child_status {
                            return Ok(status);
                        }
                    }
                    Err(e) => return Err(e).context("failed to read pty output"),
                }
            }

            if let Some(status) = child_status {
                if poll_result == 0 {
                    return Ok(status);
                }
            }
        }
    }

    fn handle_prompt(&mut self, request: PromptRequest) -> Result<()> {
        self.finish_pending_escape_sequence()?;
        self.tty.set_prompt_mode()?;
        self.tty.flush_input()?;

        let result = self.prompt_view.ask(&mut self.tty, &request);
        let _ = request.response_tx.send(result);

        if self.sanitizer.bracketed_paste_enabled() {
            // Restore xterm bracketed paste mode. This is a DEC private mode
            // sequence (`CSI ? 2004 h`): ECMA-48 defines the CSI structure,
            // while `?2004` is an xterm private parameter.
            self.tty.write_all(ENABLE_BRACKETED_PASTE)?;
        }
        self.tty.set_raw()?;
        self.tui_redraw_debouncer.schedule();
        Ok(())
    }

    fn finish_pending_escape_sequence(&mut self) -> Result<()> {
        if !self.sanitizer.has_pending_sequence() {
            return Ok(());
        }

        let deadline = Instant::now() + PROMPT_ESCAPE_TIMEOUT;
        let pty_fd = self.pty_master.as_raw_fd();
        let mut buf = [0u8; BUF_SIZE];

        while self.sanitizer.has_pending_sequence() && Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let timeout_ms = remaining.as_millis().min(10) as i32;
            let mut fd = libc::pollfd {
                fd: pty_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll receives a valid pointer to one pollfd.
            let poll_result = unsafe { libc::poll(&mut fd, 1, timeout_ms) };
            if poll_result <= 0 {
                break;
            }
            let n = read_file(&mut self.pty_master, &mut buf)?;
            if n == 0 {
                break;
            }
            let out = self.sanitizer.sanitize(&buf[..n]);
            self.tty.write_all(&out)?;
        }

        if self.sanitizer.has_pending_sequence() {
            self.sanitizer.abort_pending_sequence();
        }

        Ok(())
    }

    fn copy_window_size_to_pty(&self) {
        let mut ws = libc::winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: ioctl reads into a valid winsize pointer.
        if unsafe { libc::ioctl(self.tty.as_fd().as_raw_fd(), libc::TIOCGWINSZ, &mut ws) } == 0 {
            // SAFETY: ioctl writes the already-read winsize to the pty master.
            let _ = unsafe { libc::ioctl(self.pty_master.as_raw_fd(), libc::TIOCSWINSZ, &ws) };
        }
    }

    fn terminate_child_on_tty_close(&self) -> Result<WaitStatus> {
        let _ = kill(Pid::from_raw(-self.child.as_raw()), Signal::SIGHUP);
        self.child_status
            .recv()
            .context("failed to wait for traced child after tty close")
    }

    fn show_session_seal(&mut self) -> Result<()> {
        self.tty
            .write_all(self.prompt_view.startup_notice().as_bytes())
            .context("failed to show prompt seal")
    }

    fn signal_target_tui_redraw(pty_master: BorrowedFd<'_>) {
        let mut foreground_pgrp: libc::pid_t = 0;
        // SAFETY: ioctl(TIOCGPGRP) writes one pid_t into the valid local
        // pointer. The fd is an open pty master owned by the caller.
        if unsafe {
            libc::ioctl(
                pty_master.as_raw_fd(),
                libc::TIOCGPGRP,
                &mut foreground_pgrp,
            )
        } != 0
        {
            debug!("failed to read pty foreground process group for SIGWINCH");
            return;
        }

        if foreground_pgrp > 0 {
            let _ = kill(Pid::from_raw(-foreground_pgrp), Signal::SIGWINCH);
        }
    }
}

/// Debounces SIGWINCH after trusted prompts so TUI apps redraw without seeing
/// extra signal interruptions while Cage Box is still restoring terminal state.
struct TargetTuiRedrawDebouncer {
    tx: Option<mpsc::Sender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl TargetTuiRedrawDebouncer {
    fn new(pty_master: &File) -> Result<Self> {
        let pty_master = pty_master
            .try_clone()
            .context("failed to clone pty master for redraw scheduler")?;
        let (tx, rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            while rx.recv().is_ok() {
                loop {
                    match rx.recv_timeout(SIGWINCH_DEBOUNCE_DELAY) {
                        Ok(()) => {}
                        Err(RecvTimeoutError::Timeout) => break,
                        Err(RecvTimeoutError::Disconnected) => return,
                    }
                }
                TerminalProxy::signal_target_tui_redraw(pty_master.as_fd());
            }
        });

        Ok(Self {
            tx: Some(tx),
            worker: Some(worker),
        })
    }

    fn schedule(&self) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(());
        }
    }
}

impl Drop for TargetTuiRedrawDebouncer {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn deny_result(request: &PromptRequest) -> PromptResult {
    PromptResult {
        decision: Decision::Deny(request.path.clone(), request.perms),
        global_decision: None,
    }
}

struct PromptView {
    seal: String,
    color: bool,
}

impl PromptView {
    fn new(color: bool) -> Result<Self> {
        Ok(Self {
            seal: generate_prompt_seal().context("failed to generate prompt seal")?,
            color,
        })
    }

    fn ask(&self, tty: &mut Tty, request: &PromptRequest) -> PromptResult {
        if tty.write_all(self.body(request).as_bytes()).is_err() {
            return deny_result(request);
        }

        loop {
            if tty.write_all(self.input_prefix().as_bytes()).is_err() {
                return deny_result(request);
            }

            let input_prefix = self.input_prefix();
            let selections = prompt_selections(&request.path);
            let completion_selections = prompt_completion_selections(&request.path);
            let input =
                match tty.read_prompt_line(&input_prefix, &selections, &completion_selections) {
                    Ok(Some(input)) => input,
                    Ok(None) | Err(_) => return deny_result(request),
                };

            match input.trim() {
                "" => continue,
                "1" | "oa" => {
                    return PromptResult {
                        decision: Decision::AllowOnce,
                        global_decision: None,
                    };
                }
                input
                    if input == "2"
                        || input == "a"
                        || input.starts_with("2@")
                        || input.starts_with("a@") =>
                {
                    let permissions = match selected_permissions(input, &["2", "a"], request.perms)
                    {
                        Ok(permissions) => permissions,
                        Err(message) => {
                            let _ = tty.write_all(self.message(message).as_bytes());
                            continue;
                        }
                    };
                    return PromptResult {
                        decision: Decision::Allow(Rule::Allow(permissions, request.path.clone())),
                        global_decision: None,
                    };
                }
                "4" | "od" => {
                    return PromptResult {
                        decision: Decision::DenyOnce,
                        global_decision: None,
                    };
                }
                input
                    if input == "5"
                        || input == "d"
                        || input.starts_with("5@")
                        || input.starts_with("d@") =>
                {
                    let permissions = match selected_permissions(input, &["5", "d"], request.perms)
                    {
                        Ok(permissions) => permissions,
                        Err(message) => {
                            let _ = tty.write_all(self.message(message).as_bytes());
                            continue;
                        }
                    };
                    return PromptResult {
                        decision: Decision::Deny(request.path.clone(), permissions),
                        global_decision: None,
                    };
                }
                "7" | "af" => {
                    return PromptResult {
                        decision: Decision::Allow(Rule::Allow(
                            Permissions::all(),
                            request.path.clone(),
                        )),
                        global_decision: Some(GlobalDecision::AllowAll),
                    };
                }
                "8" | "df" => {
                    return PromptResult {
                        decision: Decision::Deny(request.path.clone(), Permissions::all()),
                        global_decision: Some(GlobalDecision::DenyAll),
                    };
                }
                "3" | "aa" => {
                    let _ = tty.write_all(self.message(
                        "Enter an ancestor shortcut to allow, optionally followed by @r, @w, @x, or a combination (for example: aaf@rw).",
                    ).as_bytes());
                }
                "6" | "da" => {
                    let _ = tty.write_all(self.message(
                        "Enter an ancestor shortcut to deny, optionally followed by @r, @w, @x, or a combination (for example: daf@rw).",
                    ).as_bytes());
                }
                input if input.starts_with("6") || input.starts_with("da") => {
                    let selection = if input.starts_with("6") {
                        input[1..].trim()
                    } else {
                        input[2..].trim()
                    };
                    match ancestor_decision(request, selection, false) {
                        Ok(result) => return result,
                        Err(message) => {
                            let _ = tty.write_all(self.message(message).as_bytes());
                        }
                    }
                }
                input if input.starts_with("3") || input.starts_with("aa") => {
                    let selection = if input.starts_with("3") {
                        input[1..].trim()
                    } else {
                        input[2..].trim()
                    };
                    match ancestor_decision(request, selection, true) {
                        Ok(result) => return result,
                        Err(message) => {
                            let _ = tty.write_all(self.message(message).as_bytes());
                        }
                    }
                }
                _ => {
                    let _ =
                        tty.write_all(self.message("Invalid input. Please try again.").as_bytes());
                }
            }
        }
    }

    fn startup_notice(&self) -> String {
        const RESET_STYLE: &str = "\x1b[0m";

        format!(
            "{RESET_STYLE}\r\n{}Cage Box prompt seal for this session: < {} >\r\n",
            self.line_prefix(),
            self.seal
        )
    }

    fn body(&self, request: &PromptRequest) -> String {
        const RESET_STYLE: &str = "\x1b[0m";
        const DISABLE_BRACKETED_PASTE: &str = "\x1b[?2004l";
        const SHOW_CURSOR: &str = "\x1b[?25h";

        let path_kind = if request.path.is_dir() {
            "Directory"
        } else if request.path.exists() {
            "File"
        } else {
            "New File"
        };
        let path = safe_path(&request.path);
        let ancestor_menu = self.ancestor_menu(&request.path, request.perms);
        let allow_once_key = self.menu_key("1", "oa");
        let allow_path_key = self.menu_key("2", "a");
        let allow_ancestor_key = self.menu_key("3", "aa");
        let deny_once_key = self.menu_key("4", "od");
        let deny_path_key = self.menu_key("5", "d");
        let deny_ancestor_key = self.menu_key("6", "da");
        let allow_all_key = self.menu_key("7", "af");
        let deny_all_key = self.menu_key("8", "df");

        format!(
            "{RESET_STYLE}{DISABLE_BRACKETED_PASTE}{SHOW_CURSOR}\r\n\r\
{top}\r\n\
{line}Cage Box: access requested for {path} ({path_kind}, {perms}).\r\n\
{line}{allow_once_key} allow once with requested permissions (this access only)\r\n\
{line}{allow_path_key} allow path [@rwx]\r\n\
{line}{allow_ancestor_key} allow ancestor (use aa<shortcut>[@rwx])\r\n\
{line}{deny_once_key} deny once\r\n\
{line}{deny_path_key} deny path [@rwx]\r\n\
{line}{deny_ancestor_key} deny ancestor (use da<shortcut>[@rwx])\r\n\
{line}{allow_all_key} allow all future accesses to all files\r\n\
{line}{deny_all_key} deny all future accesses to all files\r\n\
{ancestor_menu}\
{line}\r\n",
            top = self.top_border(),
            line = self.line_prefix(),
            path = path,
            path_kind = path_kind,
            perms = request.perms,
            allow_once_key = allow_once_key,
            allow_path_key = allow_path_key,
            allow_ancestor_key = allow_ancestor_key,
            deny_once_key = deny_once_key,
            deny_path_key = deny_path_key,
            deny_ancestor_key = deny_ancestor_key,
            allow_all_key = allow_all_key,
            deny_all_key = deny_all_key,
            ancestor_menu = ancestor_menu,
        )
    }

    fn menu_key(&self, number: &str, shortcut: &str) -> String {
        const RESET_STYLE: &str = "\x1b[0m";
        const MENU_KEY_COLOR: &str = "\x1b[1;33m";

        if self.color {
            format!(
                "{MENU_KEY_COLOR}{number}{RESET_STYLE} [{MENU_KEY_COLOR}{shortcut}{RESET_STYLE}]"
            )
        } else {
            format!("{number} [{shortcut}]")
        }
    }

    fn ancestor_menu(&self, path: &Path, requested_perms: Permissions) -> String {
        let line = self.line_prefix();
        let options = ancestor_options(path);
        if options.is_empty() {
            return format!("{line}   (no ancestor directories available)\r\n");
        }

        let mut menu = format!(
            "{line}   Ancestor shortcuts (default permissions: {requested_perms}; @rwx overrides):"
        );
        for (shortcut, ancestor) in options {
            let allow_key = self.menu_key("3", &format!("aa{shortcut}"));
            let deny_key = self.menu_key("6", &format!("da{shortcut}"));
            menu.push_str(&format!(
                "\r\n{line}   {allow_key} allow, {deny_key} deny: {}",
                safe_path(&ancestor)
            ));
        }
        menu.push_str("\r\n");
        menu
    }

    fn input_prefix(&self) -> String {
        format!("{}> ", self.line_prefix())
    }

    fn message(&self, message: &str) -> String {
        format!("{}{message}\r\n", self.line_prefix())
    }

    fn top_border(&self) -> String {
        self.border_text(&format!("╔═< Cage Box >══< {} >══", self.seal))
    }

    fn line_prefix(&self) -> String {
        self.border_text("║ ")
    }

    fn border_text(&self, text: &str) -> String {
        const RESET_STYLE: &str = "\x1b[0m";
        const PROMPT_BORDER_COLOR: &str = "\x1b[1;36m";

        if self.color {
            format!("{PROMPT_BORDER_COLOR}{text}{RESET_STYLE}")
        } else {
            text.to_string()
        }
    }
}

fn selected_permissions(
    input: &str,
    prefixes: &[&str],
    default: Permissions,
) -> Result<Permissions, &'static str> {
    for prefix in prefixes {
        if input == *prefix {
            return Ok(default);
        }
        if let Some(permission_text) = input
            .strip_prefix(prefix)
            .and_then(|suffix| suffix.strip_prefix('@'))
        {
            return permission_text
                .parse()
                .map_err(|_| "Invalid permissions. Use only r, w, and x after @.");
        }
    }

    Err("Invalid selection. Add permissions as @r, @w, @x, or a combination.")
}

fn ancestor_options(path: &Path) -> Vec<(String, std::path::PathBuf)> {
    let ancestors: Vec<std::path::PathBuf> = path
        .ancestors()
        .skip(1)
        .filter(|ancestor| !ancestor.as_os_str().is_empty())
        .map(std::path::Path::to_path_buf)
        .collect();
    let labels: Vec<String> = ancestors
        .iter()
        .map(|ancestor| {
            ancestor
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| "root".to_string())
        })
        .collect();

    let mut used = Vec::new();
    ancestors
        .into_iter()
        .zip(labels.iter())
        .map(|(ancestor, label)| {
            let characters: Vec<char> = label
                .chars()
                .filter(|character| character.is_alphanumeric())
                .collect();
            let mut shortcut = None;

            for length in 1..=characters.len() {
                let candidate: String = characters[..length].iter().collect();
                if labels
                    .iter()
                    .filter(|other| {
                        other
                            .chars()
                            .filter(|character| character.is_alphanumeric())
                            .take(length)
                            .eq(candidate.chars())
                    })
                    .count()
                    == 1
                    && !used.contains(&candidate)
                {
                    shortcut = Some(candidate);
                    break;
                }
            }

            let base = shortcut.unwrap_or_else(|| {
                characters
                    .first()
                    .map(char::to_string)
                    .unwrap_or_else(|| "a".to_string())
            });
            let mut unique = base.clone();
            let mut suffix = 1;
            while used.contains(&unique) {
                unique = format!("{base}{suffix}");
                suffix += 1;
            }
            used.push(unique.clone());
            (unique, ancestor)
        })
        .collect()
}

fn ancestor_decision(
    request: &PromptRequest,
    selection: &str,
    allow: bool,
) -> Result<PromptResult, &'static str> {
    let (shortcut, permission_text) = selection
        .split_once('@')
        .map_or((selection, None), |(shortcut, permissions)| {
            (shortcut, Some(permissions))
        });
    let options = ancestor_options(&request.path);
    let Some((_, ancestor)) = options.iter().find(|(key, _)| key == shortcut) else {
        return Err("Unknown ancestor shortcut. Use one of the shortcuts shown above.");
    };
    let permissions = match permission_text {
        Some(text) => text
            .parse::<Permissions>()
            .map_err(|_| "Invalid permissions. Use only r, w, and x after @.")?,
        None => request.perms,
    };

    let decision = if allow {
        Decision::Allow(Rule::Allow(permissions, ancestor.clone()))
    } else {
        Decision::Deny(ancestor.clone(), permissions)
    };

    Ok(PromptResult {
        decision,
        global_decision: None,
    })
}

fn generate_prompt_seal() -> Result<String> {
    const PROMPT_SEAL_EMOJIS: &[&str] = &[
        "👏", "😁", "⛷️", "🔐", "🧭", "🎲", "🛡️", "🧩", "⚙️", "🎯", "🚦", "🌈", "⭐", "🍀", "🔥",
        "💎", "🎵", "🎨", "🚀", "🌙", "☀️", "🌊", "⚡", "💡", "🔔", "🪄", "🧱", "🧪", "📌", "📎",
        "✏️", "🔧", "🪁", "🏁", "🎹", "🎺", "🎸", "🥁", "🎧", "📚", "🧮", "🔭", "🔬", "🧲", "🧯",
        "🗝️", "🏆", "🎮", "🕹️", "🧵", "🪡", "🪙", "💿", "📀", "💾", "🧰", "🛠️", "⏱️", "⌛", "🧊",
        "🌋", "🗻", "🪐", "✨",
    ];

    let mut random = [0u8; 24];
    File::open("/dev/urandom")
        .context("failed to open /dev/urandom")?
        .read_exact(&mut random)
        .context("failed to read /dev/urandom")?;

    let mut seal = String::new();
    for chunk in random.chunks_exact(8).take(3) {
        let mut value = 0u64;
        for byte in chunk {
            value = (value << 8) | u64::from(*byte);
        }
        seal.push_str(PROMPT_SEAL_EMOJIS[value as usize % PROMPT_SEAL_EMOJIS.len()]);
    }
    Ok(seal)
}

struct Tty {
    file: File,
    saved_termios: libc::termios,
    supports_color: bool,
}

impl Tty {
    fn open() -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .context("failed to open /dev/tty for interactive prompt")?;
        let mut saved_termios = empty_termios();
        // SAFETY: tcgetattr writes to a valid termios pointer for the tty fd.
        if unsafe { libc::tcgetattr(file.as_raw_fd(), &mut saved_termios) } != 0 {
            return Err(io::Error::last_os_error()).context("failed to read tty termios");
        }
        Ok(Self {
            file,
            saved_termios,
            supports_color: terminal_supports_color(),
        })
    }

    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        read_file(&mut self.file, buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.file.write_all(buf)
    }

    fn supports_color(&self) -> bool {
        self.supports_color
    }

    fn read_prompt_line(
        &mut self,
        input_prefix: &str,
        selections: &[String],
        completion_selections: &[String],
    ) -> io::Result<Option<String>> {
        let mut input = Vec::new();
        let mut completion_prefix = None;
        let mut cycling_selection = false;

        loop {
            let Some(byte) = self.read_prompt_byte(None)? else {
                return Ok(None);
            };

            match byte {
                b'\r' | b'\n' => {
                    self.write_all(b"\r\n")?;
                    return Ok(Some(String::from_utf8_lossy(&input).into_owned()));
                }
                C0_HT => {
                    let changed = if cycling_selection || input.is_empty() {
                        cycle_prompt_selection(&mut input, selections, true);
                        cycling_selection = true;
                        true
                    } else {
                        let prefix = completion_prefix.get_or_insert_with(|| input.clone());
                        complete_prompt_selection(&mut input, completion_selections, prefix, true)
                    };
                    if changed {
                        self.redraw_prompt_line(input_prefix, &input)?;
                    }
                }
                C0_ESC => {
                    if let Some(selection_direction) = self.read_prompt_escape()? {
                        completion_prefix = None;
                        cycling_selection = true;
                        cycle_prompt_selection(&mut input, selections, selection_direction);
                        self.redraw_prompt_line(input_prefix, &input)?;
                    }
                }
                CTRL_W => {
                    completion_prefix = None;
                    cycling_selection = false;
                    erase_previous_word(&mut input);
                    self.redraw_prompt_line(input_prefix, &input)?;
                }
                C0_BS | ASCII_DEL => {
                    completion_prefix = None;
                    cycling_selection = false;
                    erase_previous_character(&mut input);
                    self.redraw_prompt_line(input_prefix, &input)?;
                }
                byte if byte < PRINTABLE_ASCII_MIN => {}
                byte if input.len() < MAX_PROMPT_INPUT_LEN => {
                    completion_prefix = None;
                    cycling_selection = false;
                    input.push(byte);
                    self.write_all(&[byte])?;
                }
                _ => {
                    completion_prefix = None;
                    cycling_selection = false;
                }
            }
        }
    }

    fn read_prompt_escape(&mut self) -> io::Result<Option<bool>> {
        let Some(prefix) = self.read_prompt_byte(Some(PROMPT_INPUT_ESCAPE_TIMEOUT_MS))? else {
            return Ok(None);
        };
        let Some(direction) = self.read_prompt_byte(Some(PROMPT_INPUT_ESCAPE_TIMEOUT_MS))? else {
            return Ok(None);
        };

        let is_csi = prefix == ESC_CSI;
        let is_ss3 = prefix == b'O';
        if !is_csi && !is_ss3 {
            return Ok(None);
        }

        match direction {
            b'A' => Ok(Some(false)),
            b'B' => Ok(Some(true)),
            b'Z' if is_csi => Ok(Some(false)),
            _ => Ok(None),
        }
    }

    fn read_prompt_byte(&mut self, timeout_ms: Option<i32>) -> io::Result<Option<u8>> {
        if let Some(timeout_ms) = timeout_ms {
            let mut pollfd = libc::pollfd {
                fd: self.as_fd().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll receives a valid pointer to one pollfd.
            let poll_result = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
            if poll_result < 0 {
                return Err(io::Error::last_os_error());
            }
            if poll_result == 0 {
                return Ok(None);
            }
        }

        let mut byte = [0u8; 1];
        let n = self.read(&mut byte)?;
        Ok((n != 0).then_some(byte[0]))
    }

    fn redraw_prompt_line(&mut self, input_prefix: &str, input: &[u8]) -> io::Result<()> {
        self.write_all(b"\r")?;
        self.write_all(input_prefix.as_bytes())?;
        self.write_all(input)?;
        self.write_all(b"\x1b[K")
    }

    fn set_raw(&self) -> Result<()> {
        let mut raw = self.saved_termios;
        // SAFETY: cfmakeraw mutates the local termios value.
        unsafe { libc::cfmakeraw(&mut raw) };
        self.apply_termios(&raw)
    }

    fn set_prompt_mode(&self) -> Result<()> {
        let mut prompt = self.saved_termios;
        // Prompt input is edited by Cage Box so navigation keys and control
        // characters can be handled consistently instead of being consumed by
        // the line discipline.
        unsafe { libc::cfmakeraw(&mut prompt) };
        // Keep the terminal's normal interrupt character (typically Ctrl-C),
        // while disabling the other signal-generating control characters. The
        // prompt editor ignores those other controls itself.
        prompt.c_lflag |= libc::ISIG;
        prompt.c_cc[libc::VQUIT] = libc::_POSIX_VDISABLE;
        prompt.c_cc[libc::VSUSP] = libc::_POSIX_VDISABLE;
        prompt.c_cc[libc::VMIN] = 1;
        prompt.c_cc[libc::VTIME] = 0;
        self.apply_termios(&prompt)
    }

    fn flush_input(&self) -> Result<()> {
        // SAFETY: tcflush operates on the open tty fd and does not touch memory.
        if unsafe { libc::tcflush(self.as_fd().as_raw_fd(), libc::TCIFLUSH) } != 0 {
            return Err(io::Error::last_os_error()).context("failed to flush tty input");
        }
        Ok(())
    }

    fn restore(&self) {
        let _ = self.apply_termios(&self.saved_termios);
    }

    fn apply_termios(&self, termios: &libc::termios) -> Result<()> {
        // SAFETY: tcsetattr reads from a valid termios pointer for the tty fd.
        if unsafe { libc::tcsetattr(self.as_fd().as_raw_fd(), libc::TCSANOW, termios) } != 0 {
            return Err(io::Error::last_os_error()).context("failed to set tty termios");
        }
        Ok(())
    }
}

fn terminal_supports_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    match std::env::var("TERM") {
        Ok(term) => !term.is_empty() && term != "dumb",
        Err(_) => false,
    }
}

impl Drop for Tty {
    fn drop(&mut self) {
        self.restore();
    }
}

fn cycle_prompt_selection(input: &mut Vec<u8>, selections: &[String], forward: bool) {
    if selections.is_empty() {
        return;
    }

    let current = selections
        .iter()
        .position(|selection| input.as_slice() == selection.as_bytes());
    let next = match (current, forward) {
        (Some(index), true) => (index + 1) % selections.len(),
        (Some(index), false) => (index + selections.len() - 1) % selections.len(),
        (None, true) => 0,
        (None, false) => selections.len() - 1,
    };
    input.clear();
    input.extend_from_slice(selections[next].as_bytes());
}

fn complete_prompt_selection(
    input: &mut Vec<u8>,
    selections: &[String],
    prefix: &[u8],
    forward: bool,
) -> bool {
    let matching: Vec<usize> = selections
        .iter()
        .enumerate()
        .filter_map(|(index, selection)| selection.as_bytes().starts_with(prefix).then_some(index))
        .collect();
    if matching.is_empty() {
        return false;
    }

    let current = matching
        .iter()
        .position(|&index| input.as_slice() == selections[index].as_bytes());
    let next = match (current, forward) {
        (Some(index), true) => (index + 1) % matching.len(),
        (Some(index), false) => (index + matching.len() - 1) % matching.len(),
        (None, true) => 0,
        (None, false) => matching.len() - 1,
    };
    input.clear();
    input.extend_from_slice(selections[matching[next]].as_bytes());
    true
}

fn prompt_selections(path: &Path) -> Vec<String> {
    let mut selections: Vec<String> = [1, 2, 4, 5, 7, 8]
        .into_iter()
        .map(|number| number.to_string())
        .collect();
    let ancestors = ancestor_options(path);
    for (shortcut, _) in &ancestors {
        selections.push(format!("3{shortcut}"));
    }
    for (shortcut, _) in ancestors {
        selections.push(format!("6{shortcut}"));
    }
    selections
}

fn prompt_completion_selections(path: &Path) -> Vec<String> {
    let mut selections: Vec<String> = ["oa", "a", "aa", "od", "d", "da", "af", "df"]
        .into_iter()
        .map(str::to_string)
        .collect();
    selections.extend(prompt_selections(path));
    for (shortcut, _) in ancestor_options(path) {
        selections.push(format!("aa{shortcut}"));
        selections.push(format!("da{shortcut}"));
    }
    selections
}

fn erase_previous_word(input: &mut Vec<u8>) {
    while input.last().is_some_and(|byte| byte.is_ascii_whitespace()) {
        input.pop();
    }
    while input.last().is_some_and(|byte| !byte.is_ascii_whitespace()) {
        input.pop();
    }
}

fn erase_previous_character(input: &mut Vec<u8>) {
    input.pop();
    while input.last().is_some_and(|byte| (*byte & 0xc0) == 0x80) {
        input.pop();
    }
}

fn empty_termios() -> libc::termios {
    // SAFETY: termios is a plain old data struct and tcgetattr initializes it.
    unsafe { std::mem::zeroed() }
}

fn read_file(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match file.read(buf) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

fn safe_path(path: &Path) -> String {
    let mut out = String::new();
    out.push('"');
    for &byte in path.as_os_str().as_bytes() {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            PRINTABLE_ASCII_MIN..=PRINTABLE_ASCII_MAX => out.push(byte as char),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            _ => out.push_str(&format!("\\x{byte:02x}")),
        }
    }
    out.push('"');
    out
}

fn is_allowed_c0_control(byte: u8) -> bool {
    // ECMA-48 8.3 defines C0 controls. These are the output controls commonly
    // needed for terminal text flow and bells; other C0 bytes are discarded.
    matches!(byte, C0_BEL | C0_BS | C0_HT | C0_LF | C0_VT | C0_FF | C0_CR)
}

fn is_printable_ascii(byte: u8) -> bool {
    (PRINTABLE_ASCII_MIN..=PRINTABLE_ASCII_MAX).contains(&byte)
}

fn is_c1_control(byte: u8) -> bool {
    // ECMA-48 8.3 defines 8-bit C1 controls in 0x80..=0x9f. We drop them in
    // raw form so they cannot bypass the ESC-based allowlist.
    (C1_MIN..=C1_MAX).contains(&byte)
}

fn is_inert_high_text_byte(byte: u8) -> bool {
    // UTF-8 continuation bytes and invalid high bytes are inert by themselves in
    // UTF-8 terminals. Passing them preserves non-ASCII output and arbitrary
    // byte streams while raw C1 controls remain blocked by `is_c1_control`.
    (INERT_HIGH_TEXT_MIN..=UTF8_CONTINUATION_MAX).contains(&byte) || byte >= NON_UTF8_HIGH_BYTE_MIN
}

fn is_utf8_two_byte_start(byte: u8) -> bool {
    (UTF8_NON_C1_TWO_BYTE_MIN..=UTF8_TWO_BYTE_MAX).contains(&byte)
}

fn is_utf8_three_byte_start(byte: u8) -> bool {
    (UTF8_THREE_BYTE_MIN..=UTF8_THREE_BYTE_MAX).contains(&byte)
}

fn is_utf8_four_byte_start(byte: u8) -> bool {
    (UTF8_FOUR_BYTE_MIN..=UTF8_FOUR_BYTE_MAX).contains(&byte)
}

fn is_utf8_continuation(byte: u8) -> bool {
    (UTF8_CONTINUATION_MIN..=UTF8_CONTINUATION_MAX).contains(&byte)
}

fn is_utf8_encoded_c1_control(bytes: &[u8]) -> bool {
    // Unicode C1 controls U+0080..=U+009F encode as C2 80..=C2 9F in UTF-8.
    matches!(bytes, [UTF8_C1_CONTROL_LEAD, C1_MIN..=C1_MAX])
}

fn is_csi_parameter_byte(byte: u8) -> bool {
    // ECMA-48 5.4 parameter bytes are 0x30..=0x3f.
    (CSI_PARAM_MIN..=CSI_PARAM_MAX).contains(&byte)
}

fn is_final_byte(byte: u8) -> bool {
    // ECMA-48 5.4 final bytes are 0x40..=0x7e.
    (FINAL_BYTE_MIN..=FINAL_BYTE_MAX).contains(&byte)
}

fn is_allowed_csi_parameter_subset(byte: u8) -> bool {
    // We intentionally accept only numeric parameters plus separators and the
    // private marker used by xterm-style modes. ECMA-48 allows a broader
    // parameter byte range; unsupported forms fail closed.
    byte.is_ascii_digit()
        || matches!(
            byte,
            CSI_PARAM_SEPARATOR | CSI_PRIVATE_MARKER | CSI_SUBPARAM_SEPARATOR
        )
}

fn is_charset_prefix(byte: u8) -> bool {
    matches!(
        byte,
        CHARSET_G0_PREFIX | CHARSET_G1_PREFIX | CHARSET_G2_PREFIX | CHARSET_G3_PREFIX
    )
}

fn is_allowed_charset_final(byte: u8) -> bool {
    // Common ISO 2022 designations seen in terminal apps:
    // `B` ASCII, `0` DEC special graphics, `A` UK, and `U` null mapping.
    matches!(byte, b'0' | b'A' | b'B' | b'U')
}

fn is_direct_escape_allowed(byte: u8) -> bool {
    // Single-character escape functions commonly used by terminal apps:
    // DECSC/DECRC (`7`/`8`), RIS (`c`), IND/NEL/HTS/RI (`D`/`E`/`H`/`M`).
    matches!(byte, b'7' | b'8' | b'c' | b'D' | b'E' | b'H' | b'M')
}

fn is_allowed_csi_final(final_byte: u8) -> bool {
    // Conservative means this is an allowlist of presentation-only operations
    // needed by common TUIs: cursor movement, erasing, insertion/deletion,
    // scrolling, SGR styling, and save/restore cursor. We intentionally omit
    // terminal reports and queries such as DSR (`CSI ... n`) because those can
    // make the real terminal write bytes back into input.
    matches!(
        final_byte,
        CSI_FINAL_CURSOR_UP
            | CSI_FINAL_CURSOR_DOWN
            | CSI_FINAL_CURSOR_FORWARD
            | CSI_FINAL_CURSOR_BACKWARD
            | CSI_FINAL_CURSOR_NEXT_LINE
            | CSI_FINAL_CURSOR_PREVIOUS_LINE
            | CSI_FINAL_CURSOR_HORIZONTAL_ABSOLUTE
            | CSI_FINAL_CURSOR_POSITION
            | CSI_FINAL_HORIZONTAL_VERTICAL_POSITION
            | CSI_FINAL_ERASE_DISPLAY
            | CSI_FINAL_ERASE_LINE
            | CSI_FINAL_INSERT_CHARACTER
            | CSI_FINAL_DELETE_CHARACTER
            | CSI_FINAL_INSERT_LINE
            | CSI_FINAL_DELETE_LINE
            | CSI_FINAL_ERASE_CHARACTER
            | CSI_FINAL_SCROLL_UP
            | CSI_FINAL_SCROLL_DOWN
            | CSI_FINAL_SELECT_GRAPHIC_RENDITION
            | CSI_FINAL_SAVE_CURSOR
            | CSI_FINAL_RESTORE_CURSOR
    )
}

fn is_csi_mode_set_or_reset(final_byte: u8) -> bool {
    // ECMA-48 defines CSI ... h as Set Mode (`SM`) and CSI ... l as Reset Mode
    // (`RM`). Private modes use a leading `?` parameter; xterm defines the
    // private parameters allowed below.
    matches!(final_byte, CSI_FINAL_SET_MODE | CSI_FINAL_RESET_MODE)
}

fn is_allowed_xterm_private_mode(mode: &[u8]) -> bool {
    // These are DEC/xterm private mode parameters, not ECMA-48 standardized
    // modes. ECMA-48 defines the surrounding CSI private-parameter syntax; xterm
    // documents `?25` cursor visibility, `?47`/`?1047`/`?1049` alternate screen
    // modes, and `?2004` bracketed paste mode.
    matches!(
        mode,
        XTERM_PRIVATE_MODE_CURSOR_VISIBLE
            | XTERM_PRIVATE_MODE_ALT_SCREEN_LEGACY
            | XTERM_PRIVATE_MODE_ALT_SCREEN
            | XTERM_PRIVATE_MODE_ALT_SCREEN_SAVE_CURSOR
            | XTERM_PRIVATE_MODE_BRACKETED_PASTE
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserState {
    /// Normal text mode. Bytes are either printable text, explicitly allowed C0
    /// controls, UTF-8 text bytes, or `ESC` starting an ECMA-48 escape sequence.
    Ground,
    /// One `ESC` byte has been seen. The next byte selects an ECMA-48 escape
    /// function such as CSI (`ESC [`), OSC (`ESC ]`), DCS (`ESC P`), PM/APC, or
    /// a small directly-allowed escape function. See ECMA-48 5.3 and 8.3.
    Esc,
    /// Inside a Control Sequence Introducer sequence (`ESC [`). ECMA-48 5.4
    /// defines this as parameter bytes `0x30..=0x3f`, optional intermediates
    /// `0x20..=0x2f`, and one final byte `0x40..=0x7e`. This sanitizer accepts
    /// only parameter bytes and an allowlisted final byte.
    Csi { len: usize },
    /// Inside an Operating System Command string (`ESC ]`). ECMA-48 8.3.89
    /// defines OSC as a control string terminated by BEL or ST. We discard OSC
    /// payloads because they include clipboard and hyperlink operations.
    Osc { len: usize },
    /// Inside another ECMA-48 control string (`DCS`, `PM`, `APC`, or `SOS`).
    /// See ECMA-48 8.3 for these string controls. We discard these payloads.
    StringControl { len: usize },
    /// Saw `ESC` inside a control string. If followed by `\`, it is ST and the
    /// string ends; otherwise the string payload continues. See ECMA-48 8.3.143.
    EscInStringControl { len: usize },
    /// Saw an ISO 2022 character-set designation introducer such as `ESC (` or
    /// `ESC )`. Common one-byte designations are allowed for ncurses line
    /// drawing compatibility; others are discarded.
    Charset { prefix: u8 },
}

/// Stateful sanitizer for untrusted terminal output from the target pty.
#[derive(Debug)]
pub struct TerminalSanitizer {
    state: ParserState,
    pending: Vec<u8>,
    utf8_pending: Vec<u8>,
    utf8_remaining: usize,
    target_modes: TargetTerminalModes,
}

#[derive(Debug, Default)]
struct TargetTerminalModes {
    bracketed_paste: bool,
}

impl TerminalSanitizer {
    /// Create a sanitizer with empty parser state.
    pub fn new() -> Self {
        Self {
            state: ParserState::Ground,
            pending: Vec::new(),
            utf8_pending: Vec::new(),
            utf8_remaining: 0,
            target_modes: TargetTerminalModes::default(),
        }
    }

    /// Return the subset of `input` that is safe to write to the real terminal.
    ///
    /// The sanitizer passes ordinary printable bytes, UTF-8 text bytes, a small
    /// set of C0 text-flow controls, common CSI presentation sequences, a few
    /// ISO 2022 character-set designations, and selected xterm private modes
    /// needed by modern TUIs. The concrete byte values are named as constants
    /// near the top of this file, and allowlist predicates follow the
    /// `is_allowed_*` naming convention.
    ///
    /// The sanitizer drops terminal-to-application queries and non-presentation
    /// controls, including raw and UTF-8-encoded C1 controls, OSC, DCS, PM, APC,
    /// SOS, unknown CSI finals, unsupported private modes, and overlong or
    /// malformed escape/control strings. This keeps untrusted pty output from
    /// asking the real terminal to write bytes back into input or from changing
    /// host-terminal state such as clipboard contents.
    pub fn sanitize(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        for &byte in input {
            self.feed(byte, &mut out);
        }
        out
    }

    /// Return whether the parser is currently inside an incomplete sequence.
    pub fn has_pending_sequence(&self) -> bool {
        self.state != ParserState::Ground || self.utf8_remaining != 0
    }

    /// Discard any incomplete escape sequence and return to ground state.
    pub fn abort_pending_sequence(&mut self) {
        // Pending bytes have not been written to the real terminal yet, so
        // there is no real-terminal escape parser state to cancel here. Prompt
        // rendering emits its own cleanup for already accepted terminal modes.
        self.pending.clear();
        self.utf8_pending.clear();
        self.utf8_remaining = 0;
        self.state = ParserState::Ground;
    }

    fn bracketed_paste_enabled(&self) -> bool {
        self.target_modes.bracketed_paste
    }

    fn feed(&mut self, byte: u8, out: &mut Vec<u8>) {
        if self.state == ParserState::Ground && self.utf8_remaining != 0 {
            self.feed_utf8_continuation(byte, out);
            return;
        }

        match self.state {
            ParserState::Ground => self.feed_ground(byte, out),
            ParserState::Esc => self.feed_esc(byte, out),
            ParserState::Csi { len } => self.feed_csi(byte, len, out),
            ParserState::Osc { len } => self.feed_osc(byte, len),
            ParserState::StringControl { len } => self.feed_string_control(byte, len),
            ParserState::EscInStringControl { len } => {
                if byte == ST_FINAL {
                    self.abort_pending_sequence();
                } else {
                    self.state = ParserState::StringControl { len: len + 1 };
                    if len + 1 > MAX_STRING_CONTROL_LEN {
                        self.abort_pending_sequence();
                    }
                }
            }
            ParserState::Charset { prefix } => {
                self.pending.push(byte);
                if is_charset_prefix(prefix) && is_allowed_charset_final(byte) {
                    out.extend_from_slice(&self.pending);
                }
                self.abort_pending_sequence();
            }
        }
    }

    fn feed_ground(&mut self, byte: u8, out: &mut Vec<u8>) {
        match byte {
            C0_ESC => {
                self.pending.push(byte);
                self.state = ParserState::Esc;
            }
            byte if is_allowed_c0_control(byte) => out.push(byte),
            byte if is_printable_ascii(byte) => out.push(byte),
            byte if is_c1_control(byte) => {}
            byte if is_inert_high_text_byte(byte) => out.push(byte),
            byte if is_utf8_two_byte_start(byte) => self.start_utf8(byte, 1),
            byte if is_utf8_three_byte_start(byte) => self.start_utf8(byte, 2),
            byte if is_utf8_four_byte_start(byte) => self.start_utf8(byte, 3),
            _ => {}
        }
    }

    fn feed_esc(&mut self, byte: u8, out: &mut Vec<u8>) {
        if byte == C0_ESC {
            self.restart_escape();
            return;
        }

        self.pending.push(byte);
        match byte {
            ESC_CSI => self.state = ParserState::Csi { len: 0 },
            ESC_OSC => self.state = ParserState::Osc { len: 0 },
            ESC_DCS | ESC_PM | ESC_APC | ESC_SOS => {
                self.state = ParserState::StringControl { len: 0 }
            }
            byte if is_charset_prefix(byte) => self.state = ParserState::Charset { prefix: byte },
            byte if is_direct_escape_allowed(byte) => {
                out.extend_from_slice(&self.pending);
                self.abort_pending_sequence();
            }
            _ => self.abort_pending_sequence(),
        }
    }

    fn feed_csi(&mut self, byte: u8, len: usize, out: &mut Vec<u8>) {
        if byte == C0_ESC {
            self.restart_escape();
            return;
        }

        self.pending.push(byte);
        let next_len = len + 1;
        if next_len > MAX_CSI_LEN {
            self.abort_pending_sequence();
            return;
        }

        if is_csi_parameter_byte(byte) {
            self.state = ParserState::Csi { len: next_len };
            return;
        }

        if is_final_byte(byte) {
            if self.csi_is_allowed(byte) {
                self.update_target_modes(byte);
                out.extend_from_slice(&self.pending);
            }
            self.abort_pending_sequence();
            return;
        }

        self.abort_pending_sequence();
    }

    fn csi_is_allowed(&self, final_byte: u8) -> bool {
        let body = &self.pending[2..self.pending.len() - 1];
        if body.iter().any(|b| !is_allowed_csi_parameter_subset(*b)) {
            return false;
        }

        match final_byte {
            byte if is_allowed_csi_final(byte) => true,
            byte if is_csi_mode_set_or_reset(byte) => self.private_mode_is_allowed(body),
            _ => false,
        }
    }

    fn private_mode_is_allowed(&self, body: &[u8]) -> bool {
        let Some(rest) = body.strip_prefix(b"?") else {
            return false;
        };

        rest.split(|b| *b == CSI_PARAM_SEPARATOR)
            .all(is_allowed_xterm_private_mode)
    }

    fn update_target_modes(&mut self, final_byte: u8) {
        if !is_csi_mode_set_or_reset(final_byte) {
            return;
        }

        let body = &self.pending[2..self.pending.len() - 1];
        let Some(rest) = body.strip_prefix(b"?") else {
            return;
        };

        for mode in rest.split(|b| *b == CSI_PARAM_SEPARATOR) {
            if mode == XTERM_PRIVATE_MODE_BRACKETED_PASTE {
                self.target_modes.bracketed_paste = final_byte == CSI_FINAL_SET_MODE;
            }
        }
    }

    fn start_utf8(&mut self, byte: u8, remaining: usize) {
        self.utf8_pending.clear();
        self.utf8_pending.push(byte);
        self.utf8_remaining = remaining;
    }

    fn feed_utf8_continuation(&mut self, byte: u8, out: &mut Vec<u8>) {
        if is_utf8_continuation(byte) {
            self.utf8_pending.push(byte);
            self.utf8_remaining -= 1;
            if self.utf8_remaining == 0 {
                if !is_utf8_encoded_c1_control(&self.utf8_pending) {
                    out.extend_from_slice(&self.utf8_pending);
                }
                self.utf8_pending.clear();
            }
            return;
        }

        out.extend_from_slice(&self.utf8_pending);
        self.utf8_pending.clear();
        self.utf8_remaining = 0;
        self.feed(byte, out);
    }

    fn restart_escape(&mut self) {
        self.pending.clear();
        self.pending.push(C0_ESC);
        self.state = ParserState::Esc;
    }

    fn feed_osc(&mut self, byte: u8, len: usize) {
        match byte {
            C0_BEL => self.abort_pending_sequence(),
            C0_ESC => {
                self.pending.push(byte);
                self.state = ParserState::EscInStringControl { len };
            }
            _ => {
                let next_len = len + 1;
                if next_len > MAX_STRING_CONTROL_LEN {
                    self.abort_pending_sequence();
                } else {
                    self.state = ParserState::Osc { len: next_len };
                }
            }
        }
    }

    fn feed_string_control(&mut self, byte: u8, len: usize) {
        match byte {
            C0_ESC => {
                self.pending.push(byte);
                self.state = ParserState::EscInStringControl { len };
            }
            _ => {
                let next_len = len + 1;
                if next_len > MAX_STRING_CONTROL_LEN {
                    self.abort_pending_sequence();
                } else {
                    self.state = ParserState::StringControl { len: next_len };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sanitize(input: &[u8]) -> Vec<u8> {
        let mut sanitizer = TerminalSanitizer::new();
        sanitizer.sanitize(input)
    }

    fn sanitize_in_byte_chunks(input: &[u8]) -> Vec<u8> {
        let mut sanitizer = TerminalSanitizer::new();
        let mut out = Vec::new();
        for byte in input {
            out.extend_from_slice(&sanitizer.sanitize(&[*byte]));
        }
        out
    }

    fn assert_sanitizes_the_same_at_every_two_chunk_split(input: &[u8]) {
        let expected = sanitize(input);
        for split in 0..=input.len() {
            let mut sanitizer = TerminalSanitizer::new();
            let mut out = sanitizer.sanitize(&input[..split]);
            out.extend_from_slice(&sanitizer.sanitize(&input[split..]));
            assert_eq!(out, expected, "split at byte {split}");
        }
    }

    #[test]
    fn sanitizer_allows_text_and_common_controls() {
        assert_eq!(sanitize(b"hello\r\n\tworld"), b"hello\r\n\tworld");
    }

    #[test]
    fn sanitizer_preserves_non_ascii_utf8_bytes() {
        let text = "Japanese: こんにちは emoji: 🦀";
        assert_eq!(sanitize(text.as_bytes()), text.as_bytes());
    }

    #[test]
    fn sanitizer_preserves_non_utf8_high_bytes() {
        assert_eq!(sanitize(b"a\xa0\xffb"), b"a\xa0\xffb");
    }

    #[test]
    fn sanitizer_drops_raw_c1_controls() {
        assert_eq!(
            sanitize(b"a\x9b6nb\x9d52;c;abcd\x07c"),
            b"a6nb52;c;abcd\x07c"
        );
    }

    #[test]
    fn sanitizer_drops_utf8_encoded_c1_controls() {
        assert_eq!(
            sanitize(b"a\xc2\x9b6nb\xc2\x9d52;c;abcd\x07c"),
            b"a6nb52;c;abcd\x07c"
        );
    }

    #[test]
    fn sanitizer_allows_common_csi_sequences() {
        assert_eq!(sanitize(b"\x1b[31mred\x1b[0m"), b"\x1b[31mred\x1b[0m");
        assert_eq!(sanitize(b"\x1b[2J\x1b[H"), b"\x1b[2J\x1b[H");
    }

    #[test]
    fn sanitizer_drops_terminal_queries_and_unknown_private_modes() {
        assert_eq!(sanitize(b"a\x1b[6nb"), b"ab");
        assert_eq!(sanitize(b"a\x1b[?1000hb"), b"ab");
    }

    #[test]
    fn sanitizer_drops_osc_clipboard_and_hyperlinks() {
        assert_eq!(sanitize(b"a\x1b]52;c;abcd\x07b"), b"ab");
        assert_eq!(
            sanitize(b"a\x1b]8;;https://example.test\x07link\x1b]8;;\x07b"),
            b"alinkb"
        );
    }

    #[test]
    fn sanitizer_holds_and_finishes_incomplete_sequences() {
        let mut sanitizer = TerminalSanitizer::new();
        assert_eq!(sanitizer.sanitize(b"a\x1b["), b"a");
        assert!(sanitizer.has_pending_sequence());
        assert_eq!(sanitizer.sanitize(b"31mred"), b"\x1b[31mred");
        assert!(!sanitizer.has_pending_sequence());
    }

    #[test]
    fn sanitizer_handles_sequences_split_across_reads() {
        let input = "a\x1b[31mred\x1b[0m こんにちは \x1b[?2004h paste \x1b[?2004l".as_bytes();

        assert_eq!(sanitize_in_byte_chunks(input), sanitize(input));
        assert_sanitizes_the_same_at_every_two_chunk_split(input);
    }

    #[test]
    fn sanitizer_drops_unsafe_sequences_split_across_reads() {
        let input = b"a\x1b]52;c;SECRET\x07b\x1b[6nc\x1bPqpayload\x1b\\d";

        assert_eq!(sanitize(input), b"abcd");
        assert_eq!(sanitize_in_byte_chunks(input), b"abcd");
        assert_sanitizes_the_same_at_every_two_chunk_split(input);
    }

    #[test]
    fn sanitizer_aborts_incomplete_sequences() {
        let mut sanitizer = TerminalSanitizer::new();
        assert_eq!(sanitizer.sanitize(b"a\x1b["), b"a");
        sanitizer.abort_pending_sequence();
        assert_eq!(sanitizer.sanitize(b"31m"), b"31m");
    }

    #[test]
    fn sanitizer_restarts_escape_sequence_on_nested_esc() {
        assert_eq!(sanitize(b"\x1b\x1b[31mred"), b"\x1b[31mred");
        assert_eq!(sanitize(b"\x1b[3\x1b[31mred"), b"\x1b[31mred");
    }

    #[test]
    fn sanitizer_tracks_bracketed_paste_mode() {
        let mut sanitizer = TerminalSanitizer::new();
        assert!(!sanitizer.bracketed_paste_enabled());
        assert_eq!(sanitizer.sanitize(b"\x1b[?2004h"), b"\x1b[?2004h");
        assert!(sanitizer.bracketed_paste_enabled());
        assert_eq!(sanitizer.sanitize(b"\x1b[?2004l"), b"\x1b[?2004l");
        assert!(!sanitizer.bracketed_paste_enabled());
    }

    #[test]
    fn path_rendering_escapes_control_bytes() {
        assert_eq!(
            safe_path(Path::new("/tmp/a\u{1b}[31m")),
            "\"/tmp/a\\x1b[31m\""
        );
    }
}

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
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn run_with_timeout<F: FnOnce() + Send + 'static>(dur: Duration, f: F) {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        f();
        let _ = tx.send(());
    });
    rx.recv_timeout(dur).expect("integration test timeout");
}

fn bin_path() -> String {
    env!("CARGO_BIN_EXE_cage-box").to_string()
}

fn read_file(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match file.read(buf) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

fn allow_rx(path: &Path) -> String {
    format!("{}@rx", path.to_str().unwrap())
}

fn allow_r(path: &Path) -> String {
    format!("{}@r", path.to_str().unwrap())
}

fn allow_x(path: &Path) -> String {
    format!("{}@x", path.to_str().unwrap())
}

fn test_binary_dirs() -> (std::path::PathBuf, std::path::PathBuf) {
    let exe = std::env::current_exe().expect("current test executable");
    let deps_dir = exe.parent().expect("test executable parent").to_path_buf();
    let debug_dir = deps_dir
        .parent()
        .expect("test executable grandparent")
        .to_path_buf();
    (deps_dir, debug_dir)
}

fn compile_rust_helper(dir: &Path, name: &str, contents: &str) -> std::path::PathBuf {
    let source = dir.join(format!("{name}.rs"));
    let binary = dir.join(name);
    std::fs::write(&source, contents)
        .unwrap_or_else(|error| panic!("write {name} helper source: {error}"));
    let out = Command::new("rustc")
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap_or_else(|error| panic!("run rustc for {name} helper: {error}"));
    assert!(
        out.status.success(),
        "rustc failed for {name}\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    binary
}

fn run_interactive_until_target_prompt(
    command: Command,
    target_fragment: &str,
    target_answer: &[u8],
) -> (std::process::ExitStatus, String, bool) {
    run_interactive_until_target_prompt_with_delay(
        command,
        target_fragment,
        target_answer,
        Duration::ZERO,
    )
}

fn run_interactive_until_target_prompt_with_delay(
    mut command: Command,
    target_fragment: &str,
    target_answer: &[u8],
    target_answer_delay: Duration,
) -> (std::process::ExitStatus, String, bool) {
    let pty = nix::pty::openpty(None, None).expect("open pty");
    let slave = File::from(pty.slave);
    command
        .stdin(Stdio::from(slave.try_clone().expect("dup pty slave")))
        .stdout(Stdio::from(slave.try_clone().expect("dup pty slave")))
        .stderr(Stdio::from(slave.try_clone().expect("dup pty slave")));

    unsafe {
        command.pre_exec(|| {
            // SAFETY: setsid and TIOCSCTTY are child setup operations performed
            // immediately before exec in the spawned process.
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = command.spawn().expect("spawn cage-box under pty");
    drop(slave);

    let mut master = File::from(pty.master);
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut transcript = Vec::new();
    let mut answered_target = false;
    let mut answered_until = 0usize;
    let mut buf = [0u8; 4096];

    loop {
        if let Some(status) = child.try_wait().expect("poll child") {
            return (
                status,
                String::from_utf8_lossy(&transcript).into_owned(),
                answered_target,
            );
        }

        if Instant::now() >= deadline {
            let _ = child.kill();
            let status = child.wait().expect("wait killed child");
            return (
                status,
                String::from_utf8_lossy(&transcript).into_owned(),
                answered_target,
            );
        }

        let mut pollfd = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll receives a valid pointer to one pollfd.
        let poll_result = unsafe { libc::poll(&mut pollfd, 1, 50) };
        assert!(
            poll_result >= 0,
            "poll failed: {}",
            io::Error::last_os_error()
        );
        if poll_result == 0 {
            continue;
        }

        match read_file(&mut master, &mut buf) {
            Ok(0) => continue,
            Ok(n) => transcript.extend_from_slice(&buf[..n]),
            Err(e) if e.raw_os_error() == Some(libc::EIO) => continue,
            Err(e) => panic!("failed to read pty: {e}"),
        }

        let new_transcript = String::from_utf8_lossy(&transcript[answered_until..]);
        if new_transcript.contains("Cage Box: access requested") {
            if new_transcript.contains(target_fragment) {
                std::thread::sleep(target_answer_delay);
                master
                    .write_all(target_answer)
                    .expect("answer target interactive prompt");
                answered_target = true;
            } else {
                master
                    .write_all(b"a\n")
                    .expect("answer preliminary interactive prompt");
            }
            answered_until = transcript.len();
        }
    }
}

fn run_interactive_shell_command(mut command: Command, shell_command: &[u8]) -> (i32, String) {
    let pty = nix::pty::openpty(None, None).expect("open pty");
    let slave = File::from(pty.slave);
    command
        .stdin(Stdio::from(slave.try_clone().expect("dup pty slave")))
        .stdout(Stdio::from(slave.try_clone().expect("dup pty slave")))
        .stderr(Stdio::from(slave.try_clone().expect("dup pty slave")));

    unsafe {
        command.pre_exec(|| {
            // SAFETY: setsid and TIOCSCTTY are child setup operations performed
            // immediately before exec in the spawned process.
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = command.spawn().expect("spawn cage-box under pty");
    drop(slave);

    let mut master = File::from(pty.master);
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut transcript = Vec::new();
    let mut command_sent = false;
    let mut exit_sent = false;
    let mut answered_until = 0usize;
    let mut buf = [0u8; 4096];

    loop {
        if let Some(status) = child.try_wait().expect("poll child") {
            return (
                status.code().unwrap_or(1),
                String::from_utf8_lossy(&transcript).into_owned(),
            );
        }

        if Instant::now() >= deadline {
            let _ = child.kill();
            let status = child.wait().expect("wait killed child");
            return (
                status.code().unwrap_or(124),
                String::from_utf8_lossy(&transcript).into_owned(),
            );
        }

        let mut pollfd = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll receives a valid pointer to one pollfd.
        let poll_result = unsafe { libc::poll(&mut pollfd, 1, 50) };
        assert!(
            poll_result >= 0,
            "poll failed: {}",
            io::Error::last_os_error()
        );
        if poll_result == 0 {
            continue;
        }

        match read_file(&mut master, &mut buf) {
            Ok(0) => continue,
            Ok(n) => transcript.extend_from_slice(&buf[..n]),
            Err(e) if e.raw_os_error() == Some(libc::EIO) => continue,
            Err(e) => panic!("failed to read pty: {e}"),
        }

        let text = String::from_utf8_lossy(&transcript);
        if !command_sent && text.contains("CBTEST$ ") {
            master.write_all(shell_command).expect("send shell command");
            command_sent = true;
        }

        let new_transcript = String::from_utf8_lossy(&transcript[answered_until..]);
        if new_transcript.contains("Cage Box: access requested") {
            std::thread::sleep(Duration::from_millis(500));
            master.write_all(b"a\n").expect("answer interactive prompt");
            answered_until = transcript.len();
        }

        if command_sent && !exit_sent && text.matches("CBTEST$ ").count() >= 2 {
            master.write_all(b"exit\n").expect("exit shell");
            exit_sent = true;
        }
    }
}

#[test]
fn integration_allow_tempfile_reads() {
    run_with_timeout(Duration::from_secs(3), || {
        let bin = bin_path();

        let dir = tempdir().expect("create tempdir");
        let file_path = dir.path().join("secret.txt");
        let mut f = File::create(&file_path).expect("create file");
        const EXPECTED_CONTENT: &str = "hello-from-cage-box";
        write!(f, "{}", EXPECTED_CONTENT).expect("write file");

        let out = Command::new(&bin)
            .args(&[
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--allow-path",
                file_path.to_str().unwrap(),
                "--",
                "/bin/cat",
                file_path.to_str().unwrap(),
            ])
            .output()
            .expect("failed to run cage-box");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "expected success, got stderr: {}",
            stderr
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(stdout, EXPECTED_CONTENT, "expected file contents");
    });
}

#[test]
fn integration_interactive_prompt_allows_access_under_pty() {
    run_with_timeout(Duration::from_secs(5), || {
        let bin = bin_path();

        let dir = tempdir().expect("create tempdir");
        let file_path = dir.path().join("interactive-secret.txt");
        let mut f = File::create(&file_path).expect("create file");
        const EXPECTED_CONTENT: &str = "hello-from-interactive-cage-box";
        write!(f, "{}", EXPECTED_CONTENT).expect("write file");

        let pty = nix::pty::openpty(None, None).expect("open pty");
        let slave = File::from(pty.slave);

        let mut command = Command::new(&bin);
        command
            .args(&[
                "--interactive",
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--",
                "/bin/cat",
                file_path.to_str().unwrap(),
            ])
            .stdin(Stdio::from(slave.try_clone().expect("dup pty slave")))
            .stdout(Stdio::from(slave.try_clone().expect("dup pty slave")))
            .stderr(Stdio::from(slave.try_clone().expect("dup pty slave")));

        unsafe {
            command.pre_exec(|| {
                // SAFETY: setsid and TIOCSCTTY are process-local child setup
                // operations performed immediately before exec.
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut child = command.spawn().expect("spawn cage-box under pty");
        drop(slave);

        let mut master = File::from(pty.master);
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut transcript = Vec::new();
        let mut answered = false;
        let mut buf = [0u8; 4096];

        loop {
            if let Some(status) = child.try_wait().expect("poll child") {
                assert!(
                    status.success(),
                    "interactive cage-box failed with transcript: {}",
                    String::from_utf8_lossy(&transcript)
                );
                break;
            }

            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "interactive test timed out with transcript: {}",
                    String::from_utf8_lossy(&transcript)
                );
            }

            let mut pollfd = libc::pollfd {
                fd: master.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll receives a valid pointer to one pollfd.
            let poll_result = unsafe { libc::poll(&mut pollfd, 1, 50) };
            assert!(
                poll_result >= 0,
                "poll failed: {}",
                io::Error::last_os_error()
            );
            if poll_result == 0 {
                continue;
            }

            match read_file(&mut master, &mut buf) {
                Ok(0) => continue,
                Ok(n) => transcript.extend_from_slice(&buf[..n]),
                Err(e) if e.raw_os_error() == Some(libc::EIO) => continue,
                Err(e) => panic!("failed to read pty: {e}"),
            }

            if !answered
                && String::from_utf8_lossy(&transcript).contains("Cage Box: access requested")
            {
                master
                    .write_all(b"af\n")
                    .expect("answer interactive prompt");
                answered = true;
            }
        }

        let transcript = String::from_utf8_lossy(&transcript);
        assert!(answered, "prompt was not shown: {transcript}");
        assert!(
            transcript.contains(EXPECTED_CONTENT),
            "expected cat output in transcript: {transcript}"
        );
    });
}

#[test]
fn integration_interactive_logs_use_crlf_in_raw_mode() {
    run_with_timeout(Duration::from_secs(5), || {
        let bin = bin_path();
        let mut command = Command::new(&bin);
        command.args([
            "--interactive",
            "--verbose",
            "--allow-path",
            "%system_bins@rx",
            "--allow-path",
            "%system_libs@r",
            "--",
            "/bin/true",
        ]);

        let (status, transcript, _) =
            run_interactive_until_target_prompt(command, "no-such-prompt", b"a\n");
        assert!(status.success(), "interactive command failed: {transcript}");

        let marker = "interactive child status:";
        let marker_offset = transcript
            .find(marker)
            .unwrap_or_else(|| panic!("child-status log missing: {transcript}"));
        let log_tail = &transcript[marker_offset..];
        let newline_offset = log_tail
            .find('\n')
            .unwrap_or_else(|| panic!("child-status log is not terminated: {transcript}"));
        assert!(
            log_tail[..newline_offset].ends_with('\r'),
            "interactive log did not end with CRLF: {transcript:?}"
        );
    });
}

#[test]
fn integration_interactive_runtime_execve_allows_after_prompt() {
    run_with_timeout(Duration::from_secs(8), || {
        let bin = bin_path();
        let shell = std::fs::canonicalize("/bin/sh").expect("canonicalize /bin/sh");
        let (deps_dir, debug_dir) = test_binary_dirs();

        let mut command = Command::new(&bin);
        command.current_dir("/");
        command.env("PWD", "/");
        command.args(&[
            "--interactive",
            "--allow-path",
            &allow_rx(&shell),
            "--allow-path",
            &allow_r(&deps_dir),
            "--allow-path",
            &allow_r(&debug_dir),
            "--allow-path",
            "%system_libs@r",
            "--",
            shell.to_str().unwrap(),
            "-c",
            "exec /bin/true",
        ]);

        let (status, transcript, answered) =
            run_interactive_until_target_prompt(command, "true", b"a\n");
        assert!(answered, "execute prompt was not shown: {transcript}");
        assert!(
            status.success(),
            "expected prompted runtime exec success, transcript: {transcript}"
        );
    });
}

#[test]
fn integration_interactive_runtime_execve_allow_all_future_does_not_warn_organic() {
    run_with_timeout(Duration::from_secs(8), || {
        let bin = bin_path();
        let shell = std::fs::canonicalize("/bin/sh").expect("canonicalize /bin/sh");
        let (deps_dir, debug_dir) = test_binary_dirs();

        let mut command = Command::new(&bin);
        command.current_dir("/");
        command.env("PWD", "/");
        command.args(&[
            "--interactive",
            "--allow-path",
            &allow_rx(&shell),
            "--allow-path",
            &allow_r(&deps_dir),
            "--allow-path",
            &allow_r(&debug_dir),
            "--allow-path",
            "%system_libs@r",
            "--",
            shell.to_str().unwrap(),
            "-c",
            "exec /bin/true",
        ]);

        let (status, transcript, answered) =
            run_interactive_until_target_prompt(command, "true", b"af\n");
        assert!(answered, "execute prompt was not shown: {transcript}");
        assert!(
            status.success(),
            "expected global-allow runtime exec success, transcript: {transcript}"
        );
        assert!(
            !transcript.contains("Organic execveat is not supported"),
            "execve was misclassified as organic execveat: {transcript}"
        );
    });
}

#[test]
fn integration_interactive_restarted_execve_does_not_warn_organic_execveat() {
    run_with_timeout(Duration::from_secs(8), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let helper = compile_rust_helper(
            dir.path(),
            "signal_during_exec",
            include_str!("fixtures/ptrace_exec/signal_during_exec.rs"),
        );
        let (deps_dir, debug_dir) = test_binary_dirs();

        let mut command = Command::new(&bin);
        command.current_dir("/");
        command.env("PWD", "/");
        command.args(&[
            "--interactive",
            "--allow-path",
            &allow_rx(&helper),
            "--allow-path",
            &allow_r(&deps_dir),
            "--allow-path",
            &allow_r(&debug_dir),
            "--allow-path",
            "%system_libs@r",
            "--allow-path",
            "/@r",
            "--",
            helper.to_str().unwrap(),
        ]);

        let (status, transcript, answered) = run_interactive_until_target_prompt_with_delay(
            command,
            "true",
            b"af\n",
            Duration::from_millis(500),
        );
        assert!(answered, "execute prompt was not shown: {transcript}");
        assert!(
            status.success(),
            "expected restarted runtime exec success, transcript: {transcript}"
        );
        assert!(
            !transcript.contains("Organic execveat is not supported"),
            "restarted execve was misclassified as organic execveat: {transcript}"
        );
        assert!(
            !transcript.contains("signal-during-exec"),
            "signal handler ran while rewritten exec had an injected FD: {transcript}"
        );
    });
}

#[test]
fn integration_interactive_runtime_execve_denies_after_prompt() {
    run_with_timeout(Duration::from_secs(8), || {
        let bin = bin_path();
        let shell = std::fs::canonicalize("/bin/sh").expect("canonicalize /bin/sh");
        let (deps_dir, debug_dir) = test_binary_dirs();

        let mut command = Command::new(&bin);
        command.current_dir("/");
        command.env("PWD", "/");
        command.args(&[
            "--interactive",
            "--allow-path",
            &allow_rx(&shell),
            "--allow-path",
            &allow_r(&deps_dir),
            "--allow-path",
            &allow_r(&debug_dir),
            "--allow-path",
            "%system_libs@r",
            "--",
            shell.to_str().unwrap(),
            "-c",
            "exec /bin/true",
        ]);

        let (status, transcript, answered) =
            run_interactive_until_target_prompt(command, "true", b"d\n");
        assert!(answered, "execute prompt was not shown: {transcript}");
        assert!(
            !status.success(),
            "expected prompted runtime exec denial, transcript: {transcript}"
        );
        assert!(
            transcript.contains("Operation not permitted"),
            "expected EPERM in transcript: {transcript}"
        );
    });
}

#[test]
fn integration_interactive_bash_execve_does_not_become_organic_execveat() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let bash = std::fs::canonicalize("/bin/bash").expect("canonicalize /bin/bash");
        let cwd = std::env::current_dir().expect("current dir");

        let mut command = Command::new(&bin);
        command.env("PS1", "CBTEST$ ");
        command.args(&[
            "--interactive",
            "--allow-path",
            "/proc@r",
            "--allow-path",
            "/bin/ld.so@r",
            "--allow-path",
            &allow_r(&cwd),
            "--allow-path",
            &allow_rx(&bash),
            "--allow-path",
            "/@r",
            "--",
            bash.to_str().unwrap(),
            "--noprofile",
            "--norc",
            "-i",
        ]);

        let (code, transcript) = run_interactive_shell_command(command, b"cat /proc/self/comm\n");
        assert_eq!(code, 0, "interactive shell failed: {transcript}");
        assert!(
            !transcript.contains("Organic execveat is not supported"),
            "execve was misclassified as organic execveat: {transcript}"
        );
        assert!(
            transcript.contains("Cage Box: access requested")
                && transcript.contains("/usr/bin/cat"),
            "expected execute prompt for cat: {transcript}"
        );
    });
}

#[test]
fn integration_readlink_returns_symlink_target() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();

        let dir = tempdir().expect("create tempdir");
        let target = dir.path().join("target-file");
        File::create(&target).expect("create target");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");

        // `--seccomp-all-syscalls` enables the exec/memfd rewrite path (so the
        // spawned `readlink` runs from a memfd) and monitoring of `readlink`.
        let out = Command::new(&bin)
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--allow-path",
                &allow_r(dir.path()),
                "--",
                "/usr/bin/readlink",
                link.to_str().unwrap(),
            ])
            .output()
            .expect("failed to run cage-box");

        assert!(
            out.status.success(),
            "readlink under cage-box failed: stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            stdout.trim_end(),
            target.to_str().unwrap(),
            "readlink emulation returned the wrong symlink target",
        );
    });
}

#[test]
fn integration_path_searched_exec_skips_missing_candidate() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let helper = compile_rust_helper(
            dir.path(),
            "path_search_exec",
            include_str!("fixtures/ptrace_exec/path_search_exec.rs"),
        );

        // A nonexistent first `$PATH` entry: the rewrite must deny it with
        // ENOENT so glibc's PATH walk continues to /usr/bin, not abort on EPERM.
        let status = Command::new(&bin)
            .env("PATH", "/nonexistent-cage-box-dir:/usr/bin:/bin")
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_rx(&helper),
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--",
                helper.to_str().unwrap(),
            ])
            .status()
            .expect("failed to run cage-box");

        assert_eq!(
            status.code(),
            Some(0),
            "PATH-searched exec did not fall through the missing candidate to `true`"
        );
    });
}

#[test]
fn integration_readlink_proc_self_exe_reports_original_path() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();

        // The helper is executed from a memfd copy, so `/proc/self/exe` points at
        // the memfd; the readlink fixup should report the real path instead.
        let out = Command::new(&bin)
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--allow-path",
                "/proc@r",
                "--",
                "/usr/bin/readlink",
                "/proc/self/exe",
            ])
            .output()
            .expect("failed to run cage-box");

        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "helper failed: {stderr}");
        assert!(
            !stdout.contains("memfd"),
            "/proc/self/exe still reports the memfd: {stdout:?}"
        );
        assert_eq!(
            stdout.trim_end(),
            "/usr/bin/readlink",
            "/proc/self/exe was not rewritten to the original path (stderr: {stderr})"
        );
    });
}

#[test]
fn integration_deny_tempfile_blocks() {
    run_with_timeout(Duration::from_secs(3), || {
        let bin = bin_path();

        let dir = tempdir().expect("create tempdir");
        let file_path = dir.path().join("secret.txt");
        let mut f = File::create(&file_path).expect("create file");
        write!(f, "hello-from-cage-box").expect("write file");

        let out = Command::new(&bin)
            .args(&[
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--",
                "/bin/cat",
                file_path.to_str().unwrap(),
            ])
            .output()
            .expect("failed to run cage-box");

        assert!(
            !out.status.success(),
            "expected non-zero exit for denied access"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Permission denied"),
            "expected permission denied message, got: {}",
            stderr
        );
    });
}

#[test]
fn integration_deny_chmod_blocks() {
    run_with_timeout(Duration::from_secs(3), || {
        let bin = bin_path();

        let dir = tempdir().expect("create tempdir");
        let file_path = dir.path().join("secret.txt");
        let mut f = File::create(&file_path).expect("create file");
        write!(f, "hello-from-cage-box").expect("write file");

        let out = Command::new(&bin)
            .args(&[
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--",
                "/bin/chmod",
                "0777",
                file_path.to_str().unwrap(),
            ])
            .output()
            .expect("failed to run cage-box");

        assert!(
            !out.status.success(),
            "expected non-zero exit for denied access"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Operation not permitted"),
            "expected permission denied message, got: {}",
            stderr
        );
    });
}

// integration test to execute `chmod` command and confirm it's allowed when the path is permitted
#[test]
fn integration_allow_chmod_succeeds() {
    run_with_timeout(Duration::from_secs(3), || {
        let bin = bin_path();

        let dir = tempdir().expect("create tempdir");
        let file_path = dir.path().join("secret.txt");
        let mut f = File::create(&file_path).expect("create file");
        write!(f, "hello-from-cage-box").expect("write file");

        // Allow write on the target file path, and allow system bins/libs
        let allow_spec = format!("{}@w", file_path.to_str().unwrap());
        let out = Command::new(&bin)
            .args(&[
                "--verbose",
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--allow-path",
                &allow_spec,
                "--",
                "/bin/chmod",
                "0600",
                file_path.to_str().unwrap(),
            ])
            .env("RUST_LOG", "debug")
            .output()
            .expect("failed to run cage-box");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "expected chmod success, got stderr: {}",
            stderr
        );
    });
}

#[test]
fn integration_rule_file_chmod_sequence() {
    run_with_timeout(Duration::from_secs(5), || {
        let bin = bin_path();

        let dir = tempdir().expect("create tempdir");
        let file_a = dir.path().join("allowed_a.txt");
        let file_b = dir.path().join("allowed_b.txt");
        let file_c = dir.path().join("denied.txt");

        File::create(&file_a).expect("create file_a");
        File::create(&file_b).expect("create file_b");
        File::create(&file_c).expect("create file_c");

        let rule_path = dir.path().join("rules.cbx");
        let mut rule_file = File::create(&rule_path).expect("create rule file");
        writeln!(rule_file, "allow rx %system_bins").unwrap();
        writeln!(rule_file, "allow r %system_libs").unwrap();
        writeln!(rule_file, "allow w \"{}\"", file_a.display()).unwrap();
        writeln!(rule_file, "allow w \"{}\"", file_b.display()).unwrap();

        let run_chmod = |mode: &str, path: &Path| {
            Command::new(&bin)
                .args(&[
                    "--verbose",
                    "--rule-file",
                    rule_path.to_str().unwrap(),
                    "--",
                    "/bin/chmod",
                    mode,
                    path.to_str().unwrap(),
                ])
                .output()
                .expect("failed to run cage-box chmod")
        };

        let out_a = run_chmod("0777", &file_a);
        assert!(
            out_a.status.success(),
            "expected chmod to succeed for allowed file: {}",
            String::from_utf8_lossy(&out_a.stderr)
        );

        let out_b = run_chmod("0777", &file_b);
        assert!(
            out_b.status.success(),
            "expected chmod to succeed for second allowed file: {}",
            String::from_utf8_lossy(&out_b.stderr)
        );

        let out_c = run_chmod("0777", &file_c);
        assert!(
            !out_c.status.success(),
            "expected chmod to fail for denied file"
        );
        let stderr = String::from_utf8_lossy(&out_c.stderr);
        assert!(
            stderr.contains("Operation not permitted"),
            "expected permission error, got: {}",
            stderr
        );

        let mode_a = std::fs::metadata(&file_a)
            .expect("metadata for file_a")
            .permissions()
            .mode()
            & 0o777;
        let mode_b = std::fs::metadata(&file_b)
            .expect("metadata for file_b")
            .permissions()
            .mode()
            & 0o777;
        let mode_c = std::fs::metadata(&file_c)
            .expect("metadata for file_c")
            .permissions()
            .mode()
            & 0o777;

        assert_eq!(mode_a, 0o777, "file_a should be chmod 0777");
        assert_eq!(mode_b, 0o777, "file_b should be chmod 0777");
        assert_ne!(mode_c, 0o777, "file_c should remain unchanged");
    });
}

#[test]
fn integration_seccomp_openat_cat() {
    run_with_timeout(Duration::from_secs(3), || {
        let bin = bin_path();

        let dir = tempdir().expect("create tempdir");
        let file_path = dir.path().join("seccomp_test.txt");
        let mut f = File::create(&file_path).expect("create file");
        const EXPECTED_CONTENT: &str = "seccomp-openat-test";
        write!(f, "{}", EXPECTED_CONTENT).expect("write file");

        let out = Command::new(&bin)
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--allow-path",
                file_path.to_str().unwrap(),
                "--",
                "/bin/cat",
                file_path.to_str().unwrap(),
            ])
            .output()
            .expect("failed to run cage-box");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "expected success, got stderr: {}",
            stderr
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(stdout, EXPECTED_CONTENT, "expected file contents");
    });
}

#[test]
fn integration_seccomp_all_syscalls_traces_runtime_execve() {
    run_with_timeout(Duration::from_secs(5), || {
        let bin = bin_path();
        let shell = std::fs::canonicalize("/bin/sh").expect("canonicalize /bin/sh");
        let true_bin = std::fs::canonicalize("/bin/true").expect("canonicalize /bin/true");

        let out = Command::new(&bin)
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_rx(&shell),
                "--allow-path",
                &allow_rx(&true_bin),
                "--allow-path",
                "%system_libs@r",
                "--",
                shell.to_str().unwrap(),
                "-c",
                "exec /bin/true",
            ])
            .output()
            .expect("failed to run cage-box");

        assert!(
            out.status.success(),
            "expected runtime exec success, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });
}

#[test]
fn integration_seccomp_all_syscalls_denies_runtime_execve_without_x() {
    run_with_timeout(Duration::from_secs(5), || {
        let bin = bin_path();
        let shell = std::fs::canonicalize("/bin/sh").expect("canonicalize /bin/sh");

        let out = Command::new(&bin)
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_rx(&shell),
                "--allow-path",
                "%system_libs@r",
                "--",
                shell.to_str().unwrap(),
                "-c",
                "exec /bin/true",
            ])
            .output()
            .expect("failed to run cage-box");

        assert!(!out.status.success(), "expected runtime exec denial");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Operation not permitted"),
            "expected EPERM in stderr, got: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });
}

#[test]
fn integration_seccomp_all_syscalls_executes_with_x_without_r() {
    run_with_timeout(Duration::from_secs(5), || {
        let bin = bin_path();
        let shell = std::fs::canonicalize("/bin/sh").expect("canonicalize /bin/sh");
        let true_bin = std::fs::canonicalize("/bin/true").expect("canonicalize /bin/true");

        let out = Command::new(&bin)
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_rx(&shell),
                "--allow-path",
                &allow_x(&true_bin),
                "--allow-path",
                "%system_libs@r",
                "--",
                shell.to_str().unwrap(),
                "-c",
                "exec /bin/true",
            ])
            .output()
            .expect("failed to run cage-box");

        assert!(
            out.status.success(),
            "expected runtime exec success with execute-only rule, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });
}

#[test]
fn integration_seccomp_all_syscalls_executes_initial_command_with_x_without_r() {
    run_with_timeout(Duration::from_secs(5), || {
        let bin = bin_path();
        let true_bin = std::fs::canonicalize("/bin/true").expect("canonicalize /bin/true");

        let out = Command::new(&bin)
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_x(&true_bin),
                "--allow-path",
                "%system_libs@r",
                "--",
                true_bin.to_str().unwrap(),
            ])
            .output()
            .expect("failed to run cage-box");

        assert!(
            out.status.success(),
            "expected initial command success with execute-only rule, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });
}

#[test]
fn integration_ptrace_supervisor_waits_for_descendants_after_root_exit() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let helper = compile_rust_helper(
            dir.path(),
            "root_exits_before_descendant",
            include_str!("fixtures/ptrace_exec/root_exits_before_descendant.rs"),
        );
        let mut marker = tempfile::tempfile().expect("create descendant marker");
        // SAFETY: both fcntl commands operate on the valid marker descriptor;
        // clearing FD_CLOEXEC keeps it available to the sandboxed helper.
        unsafe {
            let flags = libc::fcntl(marker.as_raw_fd(), libc::F_GETFD);
            assert!(flags >= 0, "get marker FD flags failed");
            assert_eq!(
                libc::fcntl(marker.as_raw_fd(), libc::F_SETFD, flags & !libc::FD_CLOEXEC),
                0,
                "clear marker FD_CLOEXEC failed"
            );
        }
        let marker_fd = marker.as_raw_fd().to_string();

        let status = Command::new(&bin)
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_rx(&helper),
                "--allow-path",
                "%system_libs@r",
                "--",
                helper.to_str().unwrap(),
                &marker_fd,
            ])
            .status()
            .expect("failed to run cage-box");

        assert_eq!(status.code(), Some(7), "root exit status was not preserved");
        marker.rewind().expect("rewind descendant marker");
        let mut contents = String::new();
        marker
            .read_to_string(&mut contents)
            .expect("read descendant marker");
        assert_eq!(
            contents, "done",
            "descendant did not finish before cage-box"
        );
    });
}

#[test]
fn integration_seccomp_all_syscalls_multithreaded_execve_succeeds() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let helper = compile_rust_helper(
            dir.path(),
            "multithread_exec",
            include_str!("fixtures/ptrace_exec/multithread_exec.rs"),
        );
        let true_bin = std::fs::canonicalize("/bin/true").expect("canonicalize /bin/true");

        let out = Command::new(&bin)
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_rx(&helper),
                "--allow-path",
                &allow_rx(&true_bin),
                "--allow-path",
                "%system_libs@r",
                "--",
                helper.to_str().unwrap(),
            ])
            .output()
            .expect("failed to run cage-box");

        assert!(
            out.status.success(),
            "expected multithreaded exec success, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });
}

#[test]
fn integration_seccomp_all_syscalls_executes_relative_shebang_script() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let script = dir.path().join("relative-script");
        std::fs::write(
            &script,
            b"#!/bin/sh\nprintf 'script=%s arg=%s\\n' \"$0\" \"$1\"\n",
        )
        .expect("write script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("make script executable");
        let shell = std::fs::canonicalize("/bin/sh").expect("canonicalize /bin/sh");

        let out = Command::new(&bin)
            .current_dir(dir.path())
            .args([
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_rx(&script),
                "--allow-path",
                &allow_rx(&shell),
                "--",
                "./relative-script",
                "value",
            ])
            .output()
            .expect("run relative script under Cage Box");

        assert!(
            out.status.success(),
            "script failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "script=./relative-script arg=value\n"
        );
    });
}

#[test]
fn integration_seccomp_all_syscalls_expands_nested_shebang_arguments() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let outer = dir.path().join("outer");
        let inner = dir.path().join("inner");
        std::fs::write(&outer, format!("#!{} outer-arg\n", inner.display()))
            .expect("write outer script");
        std::fs::write(
            &inner,
            b"#!/bin/sh\nprintf '%s|%s|%s|%s\\n' \"$0\" \"$1\" \"$2\" \"$3\"\n",
        )
        .expect("write inner script");
        for script in [&outer, &inner] {
            std::fs::set_permissions(script, std::fs::Permissions::from_mode(0o755))
                .expect("make nested script executable");
        }
        let shell = std::fs::canonicalize("/bin/sh").expect("canonicalize /bin/sh");

        let out = Command::new(&bin)
            .args([
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_rx(dir.path()),
                "--allow-path",
                &allow_rx(&shell),
                "--",
                outer.to_str().unwrap(),
                "tail",
            ])
            .output()
            .expect("run nested script under Cage Box");

        assert!(
            out.status.success(),
            "nested script failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!(
                "{}|outer-arg|{}|{}\n",
                inner.display(),
                outer.display(),
                "tail"
            )
        );
    });
}

#[test]
fn integration_seccomp_all_syscalls_does_not_shell_fallback_for_plain_text_interpreter() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let script = dir.path().join("script");
        let interpreter = dir.path().join("plain-text-interpreter");
        std::fs::write(&script, format!("#!{}\n", interpreter.display())).expect("write script");
        std::fs::write(&interpreter, b"exit 0\n").expect("write plain text interpreter");
        for path in [&script, &interpreter] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
                .expect("make file executable");
        }

        let out = Command::new(&bin)
            .args([
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_rx(dir.path()),
                "--",
                script.to_str().unwrap(),
            ])
            .output()
            .expect("run script with plain text interpreter under Cage Box");

        assert!(
            !out.status.success(),
            "plain text interpreter unexpectedly ran through a shell fallback"
        );
    });
}

#[test]
fn integration_seccomp_all_syscalls_combines_interpreter_permissions_across_rules() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let script = dir.path().join("script");
        std::fs::write(&script, b"#!/bin/sh\nexit 0\n").expect("write script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("make script executable");
        let shell = std::fs::canonicalize("/bin/sh").expect("canonicalize /bin/sh");

        let out = Command::new(&bin)
            .args([
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_rx(&script),
                "--allow-path",
                &allow_r(shell.parent().expect("shell parent")),
                "--allow-path",
                &allow_x(&shell),
                "--",
                script.to_str().unwrap(),
            ])
            .output()
            .expect("run script with split interpreter permissions under Cage Box");

        assert!(
            out.status.success(),
            "split interpreter permissions were rejected: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });
}

#[test]
fn integration_seccomp_all_syscalls_enforces_shebang_recursion_limit() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let shell = std::fs::canonicalize("/bin/sh").expect("canonicalize /bin/sh");

        let make_chain = |name: &str, script_count: usize| {
            let scripts = (0..script_count)
                .map(|index| dir.path().join(format!("{name}-{index}")))
                .collect::<Vec<_>>();
            for (index, script) in scripts.iter().enumerate() {
                let contents = if let Some(next) = scripts.get(index + 1) {
                    format!("#!{}\n", next.display())
                } else {
                    "#!/bin/sh\nexit 0\n".to_string()
                };
                std::fs::write(script, contents).expect("write recursion script");
                std::fs::set_permissions(script, std::fs::Permissions::from_mode(0o755))
                    .expect("make recursion script executable");
            }
            scripts[0].clone()
        };

        let four = make_chain("four", 4);
        let five = make_chain("five", 5);
        for (script, should_succeed) in [(four, true), (five, false)] {
            let out = Command::new(&bin)
                .args([
                    "--seccomp-all-syscalls",
                    "--allow-path",
                    &allow_rx(dir.path()),
                    "--allow-path",
                    &allow_rx(&shell),
                    "--",
                    script.to_str().unwrap(),
                ])
                .output()
                .expect("run recursion script under Cage Box");
            assert_eq!(
                out.status.success(),
                should_succeed,
                "unexpected recursion result: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    });
}

#[test]
fn integration_seccomp_all_syscalls_multithreaded_shebang_exec_succeeds() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let helper = compile_rust_helper(
            dir.path(),
            "multithread_exec",
            include_str!("fixtures/ptrace_exec/multithread_exec.rs"),
        );
        let script = dir.path().join("thread-script");
        std::fs::write(&script, b"#!/bin/sh\nexit 0\n").expect("write thread script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("make thread script executable");
        let shell = std::fs::canonicalize("/bin/sh").expect("canonicalize /bin/sh");

        let out = Command::new(&bin)
            .args([
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_rx(&helper),
                "--allow-path",
                &allow_rx(&script),
                "--allow-path",
                &allow_rx(&shell),
                "--",
                helper.to_str().unwrap(),
                script.to_str().unwrap(),
            ])
            .output()
            .expect("run threaded script exec under Cage Box");

        assert!(
            out.status.success(),
            "threaded script exec failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });
}

#[test]
fn integration_interactive_executes_shebang_script() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let script = dir.path().join("interactive-script");
        std::fs::write(&script, b"#!/bin/sh\nprintf 'interactive-script-ok\\n'\n")
            .expect("write interactive script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("make interactive script executable");
        let shell = std::fs::canonicalize("/bin/sh").expect("canonicalize /bin/sh");

        let mut command = Command::new(&bin);
        command.args([
            "--interactive",
            "--allow-path",
            &allow_rx(&script),
            "--allow-path",
            &allow_rx(&shell),
            "--",
            script.to_str().unwrap(),
        ]);
        let (status, transcript, _) =
            run_interactive_until_target_prompt(command, "no-such-prompt", b"a\n");

        assert!(status.success(), "interactive script failed: {transcript}");
        assert!(
            transcript.contains("interactive-script-ok"),
            "script output missing: {transcript}"
        );
        assert!(
            !transcript.contains("Organic execveat is not supported"),
            "rewritten script exec was misclassified: {transcript}"
        );
    });
}

#[test]
fn integration_seccomp_all_syscalls_multithreaded_execve_denies_without_x() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let helper = compile_rust_helper(
            dir.path(),
            "multithread_exec",
            include_str!("fixtures/ptrace_exec/multithread_exec.rs"),
        );

        let out = Command::new(&bin)
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_rx(&helper),
                "--allow-path",
                "%system_libs@r",
                "--",
                helper.to_str().unwrap(),
            ])
            .output()
            .expect("failed to run cage-box");

        assert!(!out.status.success(), "expected multithreaded exec denial");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("exec failed"),
            "expected helper to observe exec failure, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });
}

#[test]
fn integration_seccomp_all_syscalls_concurrent_execve_does_not_nest_waits() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let helper = compile_rust_helper(
            dir.path(),
            "concurrent_exec",
            include_str!("fixtures/ptrace_exec/concurrent_exec.rs"),
        );

        let out = Command::new(&bin)
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_rx(&helper),
                "--allow-path",
                "%system_libs@r",
                "--",
                helper.to_str().unwrap(),
            ])
            .output()
            .expect("failed to run cage-box");

        assert!(
            out.status.success(),
            "concurrent exec handling failed, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("concurrent exec errors: [1, 16]"),
            "helper did not exercise the EBUSY path, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });
}

#[test]
fn integration_failed_exec_restores_original_registers() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let helper = compile_rust_helper(
            dir.path(),
            "failed_exec",
            include_str!("fixtures/ptrace_exec/failed_exec.rs"),
        );
        let true_bin = std::fs::canonicalize("/bin/true").expect("canonicalize /bin/true");

        let out = Command::new(&bin)
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_rx(&helper),
                "--allow-path",
                &allow_x(&true_bin),
                "--allow-path",
                "%system_libs@r",
                "--",
                helper.to_str().unwrap(),
            ])
            .output()
            .expect("failed to run cage-box");

        assert!(
            out.status.success(),
            "failed exec did not restore its syscall result, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("registers restored=true"),
            "helper did not verify register restoration, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });
}

#[test]
fn integration_non_executable_file_is_not_injected() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let helper = compile_rust_helper(
            dir.path(),
            "non_executable_exec",
            include_str!("fixtures/ptrace_exec/non_executable_exec.rs"),
        );
        let mut modes = vec![("no-execute-bits", 0o644)];
        if !nix::unistd::geteuid().is_root() {
            // The file owner class takes precedence over "other", so this has
            // an execute bit and is readable, but is not executable by its owner.
            modes.push(("wrong-execute-class", 0o401));
        }

        for (name, mode) in modes {
            let target = dir.path().join(name);
            std::fs::write(&target, b"not an executable").expect("write non-executable target");
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode))
                .expect("set non-executable mode");

            let out = Command::new(&bin)
                .args(&[
                    "--seccomp-all-syscalls",
                    "--allow-path",
                    &allow_rx(&helper),
                    "--allow-path",
                    &allow_x(&target),
                    "--allow-path",
                    "%system_libs@r",
                    "--",
                    helper.to_str().unwrap(),
                    target.to_str().unwrap(),
                ])
                .output()
                .expect("failed to run cage-box");

            assert!(
                out.status.success(),
                "non-executable mode {mode:o} handling failed, stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("errno=13, fds unchanged=true"),
                "helper did not verify non-injection for mode {mode:o}, stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    });
}

#[test]
fn integration_seccomp_all_syscalls_denies_organic_execveat() {
    run_with_timeout(Duration::from_secs(10), || {
        let bin = bin_path();
        let dir = tempdir().expect("create tempdir");
        let helper = compile_rust_helper(
            dir.path(),
            "organic_execveat",
            include_str!("fixtures/ptrace_exec/organic_execveat.rs"),
        );
        let true_bin = std::fs::canonicalize("/bin/true").expect("canonicalize /bin/true");

        let out = Command::new(&bin)
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                &allow_rx(&helper),
                "--allow-path",
                &allow_rx(&true_bin),
                "--allow-path",
                "%system_libs@r",
                "--",
                helper.to_str().unwrap(),
            ])
            .output()
            .expect("failed to run cage-box");

        assert!(!out.status.success(), "expected organic execveat denial");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Organic execveat is not supported by Cage Box yet"),
            "expected organic execveat warning, stderr: {stderr}"
        );
        assert!(
            stderr.contains("Operation not permitted"),
            "expected helper to observe EPERM, stderr: {stderr}"
        );
    });
}

#[test]
fn integration_proc_self_comm() {
    run_with_timeout(Duration::from_secs(3), || {
        let bin = bin_path();

        let out = Command::new(&bin)
            .args(&[
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--allow-path",
                "/proc@r",
                "--",
                "/bin/cat",
                "/proc/self/comm",
            ])
            .output()
            .expect("failed to run cage-box");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "expected success for /proc/self/comm, got stderr: {}",
            stderr
        );
        assert_eq!(
            "cat\n".as_bytes(),
            &out.stdout,
            "expected binary output from /proc/self/comm"
        );
    });
}

#[test]
fn integration_proc_thread_self_comm() {
    run_with_timeout(Duration::from_secs(3), || {
        let bin = bin_path();

        let out = Command::new(&bin)
            .args(&[
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--allow-path",
                "/proc@r",
                "--",
                "/bin/cat",
                "/proc/thread-self/comm",
            ])
            .output()
            .expect("failed to run cage-box");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "expected success for /proc/thread-self/comm, got stderr: {}",
            stderr
        );
        assert_eq!(
            "cat\n".as_bytes(),
            &out.stdout,
            "expected binary output from /proc/thread-self/comm"
        );
    });
}

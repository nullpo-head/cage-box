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
use std::io::{self, Read, Write};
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
                master.write_all(b"6\n").expect("answer interactive prompt");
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

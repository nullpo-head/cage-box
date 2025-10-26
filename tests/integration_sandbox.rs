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
use std::io::Write;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;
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

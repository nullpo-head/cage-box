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
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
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
fn integration_seccomp_exec_allow_true() {
    run_with_timeout(Duration::from_secs(3), || {
        let out = Command::new(bin_path())
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--",
                "/bin/true",
            ])
            .output()
            .expect("failed to run cage-box");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "expected seccomp exec allow to succeed, got stderr: {}",
            stderr
        );
    });
}

#[test]
fn integration_seccomp_exec_allow_shebang_script() {
    run_with_timeout(Duration::from_secs(3), || {
        let dir = tempdir().expect("create tempdir");
        let script = dir.path().join("script.bash");
        std::fs::write(&script, "#!/usr/bin/env bash\necho shebang-ok\n").expect("write script");
        let mut perms = std::fs::metadata(&script)
            .expect("metadata script")
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).expect("chmod script");

        let out = Command::new(bin_path())
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--allow-path",
                script.to_str().unwrap(),
                "--",
                script.to_str().unwrap(),
            ])
            .output()
            .expect("failed to run cage-box");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "expected shebang exec allow to succeed, got stderr: {}",
            stderr
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(stdout, "shebang-ok\n", "expected shebang script output");
    });
}

#[test]
fn integration_seccomp_shebang_preserves_original_script_path() {
    run_with_timeout(Duration::from_secs(3), || {
        let dir = tempdir().expect("create tempdir");
        let script = dir.path().join("script.bash");
        let sibling = dir.path().join("message.txt");
        std::fs::write(&sibling, "path-sensitive-ok\n").expect("write sibling file");
        std::fs::write(
            &script,
            "#!/usr/bin/env bash\ncat \"$(dirname \"$0\")/message.txt\"\n",
        )
        .expect("write script");
        let mut perms = std::fs::metadata(&script)
            .expect("metadata script")
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).expect("chmod script");

        let out = Command::new(bin_path())
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--allow-path",
                script.to_str().unwrap(),
                "--allow-path",
                sibling.to_str().unwrap(),
                "--",
                script.to_str().unwrap(),
            ])
            .output()
            .expect("failed to run cage-box");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "expected path-sensitive shebang exec to succeed, got stderr: {}",
            stderr
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(stdout, "path-sensitive-ok\n", "expected sibling file output");
    });
}

#[test]
fn integration_seccomp_descendant_exec_allow() {
    run_with_timeout(Duration::from_secs(3), || {
        let dir = tempdir().expect("create tempdir");
        let child_binary = dir.path().join("child-true");
        std::fs::copy("/bin/true", &child_binary).expect("copy child binary");
        let mut perms = std::fs::metadata(&child_binary)
            .expect("metadata child binary")
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&child_binary, perms).expect("chmod child binary");

        let command = format!("\"{}\"", child_binary.display());
        let out = Command::new(bin_path())
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--allow-path",
                child_binary.to_str().unwrap(),
                "--",
                "/bin/sh",
                "-c",
                &command,
            ])
            .output()
            .expect("failed to run cage-box");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "expected descendant exec allow to succeed, got stderr: {}",
            stderr
        );
    });
}

#[test]
fn integration_seccomp_descendant_relative_exec_allow() {
    run_with_timeout(Duration::from_secs(3), || {
        let dir = tempdir().expect("create tempdir");
        let child_binary = dir.path().join("child-true");
        std::fs::copy("/bin/true", &child_binary).expect("copy child binary");
        let mut perms = std::fs::metadata(&child_binary)
            .expect("metadata child binary")
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&child_binary, perms).expect("chmod child binary");

        let out = Command::new(bin_path())
            .current_dir(dir.path())
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--allow-path",
                child_binary.to_str().unwrap(),
                "--",
                "/bin/sh",
                "-c",
                "./child-true",
            ])
            .output()
            .expect("failed to run cage-box");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "expected relative descendant exec allow to succeed, got stderr: {}",
            stderr
        );
    });
}

#[test]
fn integration_seccomp_descendant_exec_deny() {
    run_with_timeout(Duration::from_secs(3), || {
        let dir = tempdir().expect("create tempdir");
        let child_binary = dir.path().join("child-true");
        std::fs::copy("/bin/true", &child_binary).expect("copy child binary");
        let mut perms = std::fs::metadata(&child_binary)
            .expect("metadata child binary")
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&child_binary, perms).expect("chmod child binary");

        let command = format!("\"{}\"", child_binary.display());
        let out = Command::new(bin_path())
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--",
                "/bin/sh",
                "-c",
                &command,
            ])
            .output()
            .expect("failed to run cage-box");

        assert!(
            !out.status.success(),
            "expected descendant exec deny to fail"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Operation not permitted")
                || stderr.contains("Permission denied")
                || stderr.contains("not found"),
            "expected descendant exec denial stderr, got: {}",
            stderr
        );
    });
}

#[test]
fn integration_seccomp_descendant_exec_missing_returns_enoent() {
    run_with_timeout(Duration::from_secs(3), || {
        let dir = tempdir().expect("create tempdir");
        let missing = dir.path().join("does-not-exist");
        let out = Command::new(bin_path())
            .args(&[
                "--seccomp-all-syscalls",
                "--allow-path",
                "%system_bins@rx",
                "--allow-path",
                "%system_libs@r",
                "--",
                "/usr/bin/env",
                missing.to_str().unwrap(),
            ])
            .output()
            .expect("failed to run cage-box");

        assert!(
            !out.status.success(),
            "expected missing descendant exec to fail"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("No such file or directory"),
            "expected ENOENT stderr, got: {}",
            stderr
        );
        assert!(
            !stderr.contains("Invalid argument"),
            "expected ENOENT instead of EINVAL, got: {}",
            stderr
        );
    });
}

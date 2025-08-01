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

use anyhow::{anyhow, Context, Result};
use clap::Parser;
use landlock::{
    Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreated, RulesetCreatedAttr, ABI
};
use nix::sys::ptrace;
use nix::sys::wait::{waitpid, WaitStatus};
use nix::unistd::{fork, ForkResult, Pid};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

#[derive(Parser, Debug)]
#[command(name = "cage box")]
struct Args {
    /// Allowed paths for read/write access
    #[arg(short, long, value_name = "PATH", num_args = 1..)]
    allowed_paths: Vec<PathBuf>,

    /// The script to execute
    exec_path: PathBuf,

    /// Optional arguments to pass to the script
    exec_args: Vec<PathBuf>,
}

struct PathRuleset {
    landlock_ruleset: Option<RulesetCreated>,
    allowed_paths: Vec<PathBuf>,
}

impl PathRuleset {
    pub fn new(allowed_paths: Vec<PathBuf>) -> Result<Self> {
        let abi = ABI::V4;
        let mut landlock_ruleset = Ruleset::default()
            .handle_access(AccessFs::from_all(abi))
            .context("Failed to initialize Landlock ruleset")?
            .create()?;

        for path in &allowed_paths {
            let path_beneath = PathBeneath::new(PathFd::new(path).with_context(|| format!("failed to open {}", path.display()))?, AccessFs::from_all(abi));
            landlock_ruleset = landlock_ruleset.add_rule(path_beneath).context("Failed to add Landlock rule")?;
        }

        Ok(Self {
            landlock_ruleset: Some(landlock_ruleset),
            allowed_paths,
        })
    }

    pub fn is_path_allowed<P: AsRef<Path>>(&self, path: P) -> bool {
        // TODO: ideally we should deny if an intermediate path which we find
        // during resolving symlinks recursively is not in the allowed paths.
        let real_path = match path.as_ref().canonicalize() {
            Ok(path) => path,
            Err(_) => return false,
        };
        for allowed_path in &self.allowed_paths {
            if path.as_ref().starts_with(allowed_path) &&
                real_path.starts_with(allowed_path) {
                return true;
            }
        }
        false
    }

    /// Enforce the Landlock ruleset on the current process
    pub fn enforce(&mut self) -> Result<()> {
        self.landlock_ruleset
            .take()
            .ok_or_else(|| anyhow!("Landlock ruleset already used"))?
            .restrict_self()
            .context("Failed to enforce Landlock ruleset")?;
        Ok(())
    }
}

/// Landlock does not restrict some fatal syscalls as described in `man landlock(7)`.
/// SYSCALLS_TO_TRAP is used to identify these syscalls.
pub const SYSCALLS_TO_TRAP: [i64;10] = [
    libc::SYS_chdir,
    libc::SYS_stat,
    libc::SYS_flock,
    libc::SYS_chmod,
    libc::SYS_chown,
    libc::SYS_setxattr,
    libc::SYS_utime,
    libc::SYS_ioctl,
    libc::SYS_fcntl,
    libc::SYS_access,
];

/// Run the target program with the enforced landlock ruleset and seccomp file access rules
fn run_target_program(cmd: PathBuf, args: Vec<PathBuf>, mut ruleset: PathRuleset) -> Result<()> {
    // Safety: this program is not multithreaded
    match unsafe {fork().context("Failed to fork")?} {
        ForkResult::Parent { child } => {
            loop {
                if let WaitStatus::Exited(_, status) = waitpid(child, None)? { std::process::exit(status) }
            }
        }
        ForkResult::Child => {
            ruleset
                .enforce()
                .context("Failed to enforce Landlock ruleset")?;

            // Lanlock does not restrict some fatal syscalls like chmod and chown.
            // Enforce seccomp ruleset on the process to restrict these syscalls.
            let mut filter = libseccomp::ScmpFilterContext::new_filter(libseccomp::ScmpAction::Allow)?;
            for syscall in &SYSCALLS_TO_TRAP {
                let syscall = libseccomp::ScmpSyscall::from(*syscall as i32);
                filter.add_rule(libseccomp::ScmpAction::Trace(0), syscall).with_context(|| format!("Failed to add seccomp rule for syscall {}", syscall))?;
            }
            filter.load().with_context(|| "Failed to load seccomp filter")?;

            let err = std::process::Command::new(cmd)
                .args(args)
                .exec();

            Err(anyhow::anyhow!("Failed to exec target program: {}", err))
        }
    }
}

/// Main handler for intercepted system calls
fn handle_syscall(pid: Pid, ruleset: &PathRuleset) -> Result<()> {
    let regs = ptrace::getregs(pid).context("Failed to get registers")?;
    let syscall_number = regs.orig_rax;

    let mut updated_regs = regs;

    match syscall_number as i64 {
        libc::SYS_chmod | libc::SYS_chown => {
            let path =
                get_path_from_regs(pid, regs).context("Failed to retrieve path from registers")?;

            if ruleset.is_path_allowed(&path) {
                let result = unsafe { libc::syscall(syscall_number as i64, regs.rdi, regs.rsi, regs.rdx) };
                updated_regs.rax = result as u64;
            } else {
                updated_regs.rax = libc::EPERM as u64;
            }
            updated_regs.orig_rax = -1i64 as u64; // Prevent syscall execution
            ptrace::setregs(pid, updated_regs).context("Failed to set registers")?;
        }
        _ => {
            ptrace::syscall(pid, None).context("Failed to continue syscall")?;
        }
    }
    Ok(())
}

fn get_path_from_regs(pid: Pid, regs: libc::user_regs_struct) -> Result<String> {
    let path_ptr = regs.rdi;
    let path = read_string_from_process_memory(pid, path_ptr as usize)?;
    Ok(path)
}

fn read_string_from_process_memory(pid: Pid, addr: usize) -> Result<String> {
    let mut result = String::new();
    let mut offset = 0;

    loop {
        let data = ptrace::read(pid, (addr + offset) as *mut std::ffi::c_void)
            .context("Failed to read process memory")?;
        if data == 0 {
            break;
        }
        let bytes: [u8; 8] = data.to_ne_bytes();
        for &byte in &bytes {
            if byte == 0 {
                break;
            }
            result.push(byte as char);
        }
        offset += 8;
    }

    Ok(result)
}

fn main() -> Result<()> {
    let args = Args::parse();

    let ruleset =
        PathRuleset::new(args.allowed_paths).context("Failed to create ruleset")?;

    run_target_program(args.exec_path, args.exec_args, ruleset)
}

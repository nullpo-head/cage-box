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
use clap::Parser;
use log::{debug, error};
use nix::{
    sys::{ptrace, signal},
    unistd,
};
use std::{ffi::OsString, os::unix::process::CommandExt, process::Command};

mod cli;
mod exec;
mod interactive;
mod landlock;
mod monitor;
mod rule_language;
mod rules;
mod seccomp;
mod sys_util;

use crate::cli::Cli;
use crate::exec::{ExecSession, run_shebang_trampoline, setup_ptrace_exec_filter, wait_for_child_exit};
use crate::interactive::{InteractivePolicy, TerminalPrompt};
use crate::monitor::{setup_seccomp_filter, start_monitoring};
use crate::rule_language::{FileRuleExporter, load_rule_file, save_rule_file};
use crate::rules::{Permissions, Rule, RuleSet, SystemResolver};
use crate::sys_util::create_unix_socketpair;

fn main() -> Result<()> {
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    if raw_args.get(1).and_then(|arg| arg.to_str()) == Some("shebang") {
        return run_shebang_trampoline(&raw_args[2..]);
    }

    let args = Cli::parse();

    env_logger::Builder::new()
        .filter_level(args.verbosity.log_level_filter())
        .init();

    let resolver = SystemResolver;
    let mut ruleset = RuleSet::default();

    if let Some(rule_path) = args.rule_file {
        let parsed_rules = load_rule_file(&rule_path, &resolver)
            .with_context(|| format!("Failed to load rule file {}", rule_path.display()))?;
        ruleset.rules.extend(parsed_rules.rules);
    }

    for allowed_path in args.allow {
        let rules_vec = Rule::allow_from_path(allowed_path.perms, &allowed_path.path, &resolver)?;
        ruleset.rules.extend(rules_vec);
    }
    debug!("Ruleset: {:?}", ruleset);

    if let Some(output_path) = &args.output_rule_file {
        if let Err(e) = save_rule_file(output_path, &ruleset) {
            error!("Failed to save initial rule file: {:?}", e);
        }
    }

    let (uxsock_parent, uxsock_child) =
        create_unix_socketpair().with_context(|| "Failed to create Unix socket pair")?;

    let mut command = Command::new(&args.command);
    command.args(&args.args);
    let enable_exec_tracing = args.interactive || args.seccomp_all_syscalls;
    let cage_box_path = std::env::current_exe()
        .with_context(|| "Failed to resolve the Cage Box executable path")?
        .canonicalize()
        .with_context(|| "Failed to canonicalize the Cage Box executable path")?;

    if enable_exec_tracing {
        ruleset
            .rules
            .push(Rule::Allow(Permissions::READ | Permissions::EXECUTE, cage_box_path.clone()));
        ruleset.rules.extend(
            Rule::allow_from_path(Permissions::READ, "%system_libs", &resolver)
                .with_context(|| "Failed to allow system libraries for shebang trampoline")?,
        );
    }

    // SAFETY: We do not have any threads at this point
    let child = match unsafe { unistd::fork().with_context(|| "Failed to fork child process")? } {
        unistd::ForkResult::Child => {
            drop(uxsock_parent);
            let sandbox_result: Result<_> = {
                landlock::apply(&ruleset).with_context(|| "Failed to apply sandbox rules")?;
                let notif_fd = setup_seccomp_filter(args.seccomp_all_syscalls || args.interactive)
                    .with_context(|| "Failed to set up seccomp filter")?;
                uxsock_child
                    .send_fd(notif_fd)
                    .with_context(|| "Failed to send a notification fd")?;

                if enable_exec_tracing {
                    ptrace::traceme().with_context(|| "Failed to enable ptrace tracing")?;
                    setup_ptrace_exec_filter()
                        .with_context(|| "Failed to install ptrace exec filter")?;
                    signal::raise(signal::Signal::SIGSTOP)
                        .with_context(|| "Failed to stop for the ptrace monitor")?;
                }

                // Wait for the ready signal from the parent.
                uxsock_child.pong()?;
                Ok(())
            };
            match sandbox_result {
                Ok(()) => {}
                Err(e) => {
                    error!("Failed to setup the sandbox: {:?}", e);
                    std::process::exit(1);
                }
            };
            let exec_result: Result<_> = {
                let e = command.exec();
                Err(anyhow!("Failed to execute the command: {:?}", e))
            };
            match exec_result {
                Ok(()) => unreachable!(),
                Err(e) => {
                    error!("Failed to execute the command: {:?}", e);
                    std::process::exit(1);
                }
            }
        }
        unistd::ForkResult::Parent { child } => {
            drop(uxsock_child);
            child
        }
    };

    let notif_fd = uxsock_parent
        .recv_fd()
        .with_context(|| "Failed to receive notification fd")?
        .pop()
        .with_context(|| "No notification fd was sent from the child")?;

    let exec_session = if enable_exec_tracing {
        Some(ExecSession::new_with_cage_box_path(cage_box_path))
    } else {
        None
    };

    if args.interactive {
        let mut policy = InteractivePolicy::new(ruleset.clone(), TerminalPrompt::new());
        if let Some(path) = args.output_rule_file {
            policy.set_exporter(FileRuleExporter::new(path));
        }
        start_monitoring(notif_fd, policy, exec_session.clone());
    } else {
        start_monitoring(notif_fd, ruleset.clone(), exec_session.clone());
    }

    let exit_code = wait_for_child_exit(child, &uxsock_parent, exec_session)
        .with_context(|| "Failed while monitoring the child process")?;
    debug!("Child completed with exit code {}", exit_code);
    std::process::exit(exit_code);
}

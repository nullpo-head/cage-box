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
    sys::wait::{WaitStatus, waitpid},
    unistd,
};
use std::{
    ffi::OsStr,
    os::unix::process::CommandExt,
    process::{Command, exit},
};

mod cli;
mod interactive;
mod landlock;
mod monitor;
mod ptrace_exec;
mod rule_language;
mod rules;
mod seccomp;
mod shebang;
mod sys_util;
mod terminal;

use crate::cli::Cli;
use crate::interactive::InteractivePolicy;
use crate::monitor::{setup_seccomp_filter, start_monitoring};
use crate::ptrace_exec::{ExecRewriteState, start_ptrace_monitor};
use crate::rule_language::{FileRuleExporter, load_rule_file, save_rule_file};
use crate::rules::{Permissions, Rule, RuleSet, SystemResolver};
use crate::sys_util::create_unix_socketpair;
use crate::terminal::TerminalPromptRuntime;

fn main() -> Result<()> {
    // This is a special path to build a trampoline script for shebang execution in the interactive
    // mode. Not a user-facing interface.
    let mut raw_args = std::env::args_os();
    raw_args.next();
    if raw_args.next().as_deref() == Some(OsStr::new("shebang")) {
        env_logger::Builder::new().init();
        return shebang::run_helper(raw_args.collect());
    }

    // Here goes the regular user-facing CLI.
    let args = Cli::parse();

    let mut logger = env_logger::Builder::new();
    logger.filter_level(args.verbosity.log_level_filter());
    if args.interactive {
        // The terminal proxy puts the controlling terminal in raw mode, which
        // disables the usual NL-to-CRLF output translation.
        logger.format_suffix("\r\n");
    }
    logger.init();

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
    let trace_exec = args.interactive || args.seccomp_all_syscalls;
    if trace_exec {
        let helper_path = std::env::current_exe()
            .with_context(|| "Failed to resolve the Cage Box executable path")?;
        shebang::validate_helper_path(&helper_path)?;
        ruleset.rules.push(Rule::Allow(
            Permissions::READ | Permissions::EXECUTE,
            helper_path,
        ));
        ruleset.rules.extend(Rule::allow_from_path(
            Permissions::READ,
            "%system_libs",
            &resolver,
        )?);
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

    let mut prompt_runtime = if args.interactive {
        Some(TerminalPromptRuntime::new().with_context(|| "Failed to initialize prompt runtime")?)
    } else {
        None
    };
    let exec_state = trace_exec.then(ExecRewriteState::new);

    // SAFETY: We do not have any threads at this point
    let child = match unsafe { unistd::fork().with_context(|| "Failed to fork child process")? } {
        unistd::ForkResult::Child => {
            if let Some(mut prompt_runtime) = prompt_runtime {
                if let Err(e) = prompt_runtime.setup_child() {
                    error!("Failed to setup child pty: {:?}", e);
                    std::process::exit(1);
                }
            }

            drop(uxsock_parent);
            let sandbox_result: Result<_> = {
                landlock::apply(&ruleset).with_context(|| "Failed to apply sandbox rules")?;
                let notif_fd = setup_seccomp_filter(trace_exec, trace_exec)
                    .with_context(|| "Failed to set up seccomp filter")?;
                uxsock_child
                    .send_fd(notif_fd)
                    .with_context(|| "Failed to send a notification fd")?;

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

    if args.interactive {
        let trace_status = start_ptrace_monitor(
            child,
            exec_state
                .clone()
                .with_context(|| "interactive mode did not create exec rewrite state")?,
        )
        .with_context(|| "Failed to start ptrace monitor")?;
        let prompt_runtime = prompt_runtime
            .take()
            .with_context(|| "interactive mode did not create a prompt runtime")?;
        let prompt = prompt_runtime.prompt();
        let mut policy = InteractivePolicy::new(ruleset.clone(), prompt);
        if let Some(path) = args.output_rule_file {
            policy.set_exporter(FileRuleExporter::new(path));
        }
        let target_tty = prompt_runtime
            .target_tty()
            .with_context(|| "Failed to retain target controlling tty")?;
        start_monitoring(notif_fd, policy, exec_state.clone(), Some(target_tty));

        let proxy = prompt_runtime
            .into_proxy(child, trace_status)
            .with_context(|| "Failed to initialize terminal proxy")?;

        // Let the child do exec after both the monitor and terminal proxy are ready.
        uxsock_parent.ping()?;
        let status = proxy.run().with_context(|| "terminal proxy failed")?;
        exit_with_status(status);
    } else {
        let trace_status = if trace_exec {
            Some(
                start_ptrace_monitor(
                    child,
                    exec_state
                        .clone()
                        .with_context(|| "traced mode did not create exec rewrite state")?,
                )
                .with_context(|| "Failed to start ptrace monitor")?,
            )
        } else {
            None
        };
        start_monitoring(notif_fd, ruleset.clone(), exec_state.clone(), None);

        // Let the child do exec
        uxsock_parent.ping()?;
        let status = if let Some(trace_status) = trace_status {
            trace_status
                .recv()
                .with_context(|| "Failed to wait for traced child process")?
        } else {
            waitpid(child, None).with_context(|| "Failed to wait for child process")?
        };

        exit_with_status(status);
    }
}

fn exit_with_status(status: WaitStatus) -> ! {
    match status {
        WaitStatus::Exited(_, code) => {
            debug!("Child exited with code {}", code);
            exit(code);
        }
        WaitStatus::Signaled(_, signal, _) => {
            debug!("Child signaled: {:?}", signal);
            exit(1);
        }
        _ => {
            error!("[BUG] status should not be {:?}", status);
            exit(1);
        }
    }
}

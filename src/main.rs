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
use anyhow::{Context, Result};
use clap::Parser;
use log::{debug, error, info};
use nix::{
    sys::wait::{WaitStatus, waitpid},
    unistd,
};
use std::{
    ffi::CString,
    process::{Command, exit},
};

mod cli;
mod interactive;
mod landlock;
mod monitor;
mod rule_language;
mod rules;
mod seccomp;
mod sys_util;

use crate::cli::Cli;
use crate::interactive::{InteractivePolicy, TerminalPrompt};
use crate::monitor::{setup_seccomp_filter, start_monitoring};
use crate::rule_language::{FileRuleExporter, load_rule_file, save_rule_file};
use crate::rules::{Rule, RuleSet, SystemResolver};
use crate::sys_util::create_unix_socketpair;

fn main() -> Result<()> {
    let args = Cli::parse();

    env_logger::Builder::new()
        .filter_level(args.verbosity.log_level_filter())
        .init();

    info!("Allowed paths: {:?}", args.allow);
    if args.rule_file.is_some() {
        info!("Rule files: {:?}", args.rule_file);
    }
    info!("Command: {:?}", args.command);
    debug!("Parsed arguments: {:?}", args);

    let resolver = SystemResolver;
    let mut ruleset = RuleSet::default();

    if let Some(rule_path) = args.rule_file {
        let parsed_rules = load_rule_file(&rule_path, &resolver)
            .with_context(|| format!("Failed to load rule file {}", rule_path.display()))?;
        info!(
            "Loaded {} rules from {}",
            parsed_rules.rules.len(),
            rule_path.display()
        );
        ruleset.rules.extend(parsed_rules.rules);
    }

    for allowed_path in args.allow {
        let rules_vec = Rule::allow_from_path(allowed_path.perms, &allowed_path.path, &resolver)?;
        ruleset.rules.extend(rules_vec);
    }
    info!("Ruleset: {:?}", ruleset);

    if let Some(output_path) = &args.output_rule_file {
        if let Err(e) = save_rule_file(output_path, &ruleset) {
            error!("Failed to save initial rule file: {:?}", e);
        }
    }

    let (uxsock_parent, uxsock_child) =
        create_unix_socketpair().with_context(|| "Failed to create Unix socket pair")?;

    let mut command = Command::new(&args.command);
    command.args(&args.args);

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
                let path = CString::new(args.command)?;
                let mut argv = args
                    .args
                    .into_iter()
                    .map(|arg| CString::new(arg).with_context(|| "Failed to create a CString"))
                    .collect::<Result<Vec<_>>>()?;
                argv.insert(0, path.clone());
                unistd::execv(path.as_ref(), &argv)
                    .with_context(|| "Failed to execute a command")?;
                Ok(())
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
        let mut policy = InteractivePolicy::new(ruleset.clone(), TerminalPrompt::new());
        if let Some(path) = args.output_rule_file {
            policy.set_exporter(FileRuleExporter::new(path));
        }
        start_monitoring(notif_fd, policy);
    } else {
        start_monitoring(notif_fd, ruleset.clone());
    }

    // Let the child do exec
    uxsock_parent.ping()?;
    let status = waitpid(child, None).with_context(|| "Failed to wait for child process")?;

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

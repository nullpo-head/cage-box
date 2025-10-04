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
use std::process::{Command, exit};

mod cli;
mod rules;
mod sandbox;
use cli::Cli;
use rules::{Rule, RuleSet, SystemResolver};

fn main() -> Result<()> {
    let args = Cli::parse();

    env_logger::Builder::new()
        .filter_level(args.verbosity.log_level_filter())
        .init();

    info!("Allowed paths: {:?}", args.allow);
    info!("Command: {:?}", args.command);
    debug!("Parsed arguments: {:?}", args);

    let resolver = SystemResolver;
    let mut ruleset = RuleSet::default();
    for allowed_path in args.allow {
        let expanded_paths = rules::expand_path(&allowed_path.path, &resolver)?;
        for path in expanded_paths {
            ruleset.rules.push(Rule::Allow(allowed_path.perms, path));
        }
    }
    info!("Ruleset: {:?}", ruleset);

    if let Err(e) = sandbox::apply(&ruleset) {
        error!("Failed to apply sandbox rules: {}", e);
        std::process::exit(1);
    }

    let mut command = Command::new(&args.command);
    command.args(&args.args);

    let mut child = command
        .spawn()
        .with_context(|| format!("Failed to spawn child process '{}'", args.command))?;
    let status = child.wait()?;

    if let Some(code) = status.code() {
        exit(code);
    } else {
        error!("Command terminated by signal");
        exit(1);
    }
}

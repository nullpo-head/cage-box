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
use crate::rules::Permissions;
use anyhow::{Result, bail};
use clap::Parser;
use clap_verbosity_flag::{InfoLevel, Verbosity};
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Debug, Clone)]
pub struct AllowedPath {
    pub path: String,
    pub perms: Permissions,
}

impl FromStr for AllowedPath {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let at_idx = s.rfind('@');

        let (path_part, perms_part) = match at_idx {
            Some(idx) => (&s[..idx], Some(s[idx + 1..].trim())),
            None => (s, None),
        };

        let path_part = path_part.trim().to_string();
        if path_part.is_empty() {
            bail!("Invalid --allow-path format: {}. Path is empty", s);
        }

        let perms = match perms_part {
            Some(p) if !p.is_empty() => Permissions::from_str(p)?,
            _ => Permissions::READ | Permissions::WRITE | Permissions::EXECUTE,
        };

        Ok(AllowedPath {
            path: path_part,
            perms,
        })
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "cage-box",
    about = "A rootless sandbox for running untrusted applications."
)]
pub struct Cli {
    #[arg(
        long = "allow-path",
        short = 'p',
        help = "Allow a path with optional permissions (e.g., /path/to/file@rw). If omitted, defaults to rwx",
        value_parser = clap::value_parser!(AllowedPath)
    )]
    pub allow: Vec<AllowedPath>,

    #[arg(
        long = "rule-file",
        short = 'r',
        value_name = "FILE",
        help = "Load allow rules from a cbx file",
        value_parser = clap::value_parser!(PathBuf)
    )]
    pub rule_file: Option<PathBuf>,

    #[arg(
        long = "output-rule-file",
        short = 'o',
        value_name = "FILE",
        help = "Save the effective ruleset to a cbx file",
        value_parser = clap::value_parser!(PathBuf)
    )]
    pub output_rule_file: Option<PathBuf>,

    #[arg(name = "COMMAND", help = "The command to execute in the sandbox")]
    pub command: String,
    pub args: Vec<String>,

    #[command(flatten)]
    pub verbosity: Verbosity<InfoLevel>,

    #[arg(
        long = "seccomp-all-syscalls",
        help = "Monitor all implemented syscalls with seccomp, including ones that Landlock can cover"
    )]
    pub seccomp_all_syscalls: bool,

    #[arg(
        long = "interactive",
        short = 'i',
        help = "Enable interactive mode to ask users for permission when a rule is not found"
    )]
    pub interactive: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Permissions;
    use std::str::FromStr;

    #[test]
    fn parse_with_permissions() {
        let ap = AllowedPath::from_str("/path/to/file@rw").unwrap();
        assert_eq!(ap.path, "/path/to/file");
        assert_eq!(ap.perms, Permissions::READ | Permissions::WRITE);
    }

    #[test]
    fn parse_without_permissions_defaults_all() {
        let ap = AllowedPath::from_str("/path/to/file").unwrap();
        assert_eq!(ap.path, "/path/to/file");
        assert_eq!(
            ap.perms,
            Permissions::READ | Permissions::WRITE | Permissions::EXECUTE
        );
    }

    #[test]
    fn parse_path_containing_at() {
        let ap = AllowedPath::from_str("/some@host/path@r").unwrap();
        assert_eq!(ap.path, "/some@host/path");
        assert_eq!(ap.perms, Permissions::READ);
    }

    #[test]
    fn parse_trailing_at_defaults_all() {
        let ap = AllowedPath::from_str("/path/to/file@").unwrap();
        assert_eq!(ap.path, "/path/to/file");
        assert_eq!(
            ap.perms,
            Permissions::READ | Permissions::WRITE | Permissions::EXECUTE
        );
    }

    #[test]
    fn parse_empty_path_error() {
        assert!(AllowedPath::from_str("@rw").is_err());
    }
}

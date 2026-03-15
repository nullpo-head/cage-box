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
use crate::monitor::Policy;
use crate::rule_language::FileRuleExporter;
use crate::rules::{FdBackedPath, Permissions, Rule, RuleSet};
use std::collections::HashSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone)]
pub enum Decision {
    Allow(Rule),
    Deny(PathBuf, Permissions),
}

pub trait UserPrompt: Send + Sync {
    fn ask(&self, path: &Path, perms: Permissions) -> Decision;
}

pub struct TerminalPrompt {
    global_decision: Mutex<Option<GlobalDecision>>,
}

#[derive(Debug, Clone, Copy)]
enum GlobalDecision {
    AllowAll,
    DenyAll,
}

impl TerminalPrompt {
    pub fn new() -> Self {
        Self {
            global_decision: Mutex::new(None),
        }
    }
}

impl UserPrompt for TerminalPrompt {
    fn ask(&self, path: &Path, perms: Permissions) -> Decision {
        {
            let global = self.global_decision.lock().unwrap();
            match *global {
                Some(GlobalDecision::AllowAll) => {
                    return Decision::Allow(Rule::Allow(Permissions::all(), path.to_path_buf()));
                }
                Some(GlobalDecision::DenyAll) => {
                    return Decision::Deny(path.to_path_buf(), Permissions::all());
                }
                None => {}
            }
        }

        let path_type = if path.is_dir() {
            "Directory"
        } else if path.exists() {
            "File"
        } else {
            "New File"
        };

        println!(
            "Cage Box: Access requested for {:?} ({}, {:?}).",
            path, path_type, perms
        );
        println!("Select action:");
        println!("1. [a]llow this path (with requested permissions)");
        println!("2. allow all permissions for this path");
        println!("3. allow [p]arent directory (with requested permissions)");
        println!("4. [d]eny this access");
        println!("5. deny all permissions for this path");
        println!("6. allow all future accesses");
        println!("7. deny all future accesses");

        loop {
            print!("> ");
            io::stdout().flush().unwrap();

            let mut input = String::new();
            match io::stdin().read_line(&mut input) {
                Ok(0) | Err(_) => {
                    // EOF or an error, default to deny for safety
                    return Decision::Deny(path.to_path_buf(), perms);
                }
                Ok(_) => {}
            }

            let input_trim = input.trim();
            if input_trim.is_empty() {
                continue;
            }

            match input_trim {
                "1" | "a" => {
                    return Decision::Allow(Rule::Allow(perms, path.to_path_buf()));
                }
                "2" => {
                    return Decision::Allow(Rule::Allow(Permissions::all(), path.to_path_buf()));
                }
                "3" | "p" => {
                    if let Some(parent) = path.parent() {
                        return Decision::Allow(Rule::Allow(perms, parent.to_path_buf()));
                    } else {
                        println!("No parent directory.");
                        continue;
                    }
                }
                "4" | "d" => {
                    return Decision::Deny(path.to_path_buf(), perms);
                }
                "5" => {
                    return Decision::Deny(path.to_path_buf(), Permissions::all());
                }
                "6" => {
                    *self.global_decision.lock().unwrap() = Some(GlobalDecision::AllowAll);
                    return Decision::Allow(Rule::Allow(Permissions::all(), path.to_path_buf()));
                }
                "7" => {
                    *self.global_decision.lock().unwrap() = Some(GlobalDecision::DenyAll);
                    return Decision::Deny(path.to_path_buf(), Permissions::all());
                }
                _ => {
                    println!("Invalid input. Please try again.");
                }
            }
        }
    }
}

struct InteractiveState {
    dynamic_rules: RuleSet,
    denied_cache: HashSet<(PathBuf, Permissions)>,
}

pub struct InteractivePolicy<P> {
    base_rules: RuleSet,
    state: Mutex<InteractiveState>,
    prompt: P,
    exporter: Option<FileRuleExporter>,
}

impl<P: UserPrompt> InteractivePolicy<P> {
    pub fn new(base_rules: RuleSet, prompt: P) -> Self {
        Self {
            base_rules,

            state: Mutex::new(InteractiveState {
                dynamic_rules: RuleSet::default(),

                denied_cache: HashSet::new(),
            }),

            prompt,

            exporter: None,
        }
    }

    pub fn set_exporter(&mut self, exporter: FileRuleExporter) {
        self.exporter = Some(exporter);
    }

    fn export_rules(&self, state: &InteractiveState) {
        if let Some(exporter) = &self.exporter {
            let mut combined = self.base_rules.clone();
            combined.rules.extend(state.dynamic_rules.rules.clone());
            if let Err(e) = exporter.export(&combined) {
                eprintln!("Failed to export rules: {:?}", e);
            }
        }
    }
}

impl<P: UserPrompt> Policy for InteractivePolicy<P> {
    fn allows_path(&self, path: &FdBackedPath, perms: Permissions) -> bool {
        // Scope the lock
        {
            let state = self.state.lock().unwrap();

            if self.base_rules.allows_path(path, perms) {
                return true;
            }
            if state.dynamic_rules.allows_path(path, perms) {
                return true;
            }

            let resolved_path = match path.destination() {
                Ok(p) => p,
                Err(_) => return false, // Cannot verify path
            };

            if state.denied_cache.contains(&(resolved_path.clone(), perms)) {
                return false;
            }
            if state
                .denied_cache
                .contains(&(resolved_path.clone(), Permissions::all()))
            {
                return false;
            }
        }

        // Release lock before prompting to avoid holding it during IO
        let resolved_path = match path.destination() {
            Ok(p) => p,
            Err(_) => return false,
        };

        let decision = self.prompt.ask(&resolved_path, perms);

        let mut state = self.state.lock().unwrap();

        match decision {
            Decision::Allow(rule) => {
                state.dynamic_rules.rules.push(rule);
                self.export_rules(&state);
                true
            }
            Decision::Deny(p, perms) => {
                state.denied_cache.insert((p, perms));
                false
            }
        }
    }

    fn get_allowed_perms(&self, path: &FdBackedPath) -> Permissions {
        let state = self.state.lock().unwrap();

        let base_perms = self.base_rules.get_allowed_perms(path);
        let dynamic_perms = state.dynamic_rules.get_allowed_perms(path);
        base_perms | dynamic_perms
    }
}

#[cfg(test)]
mod tests {
    use crate::rules::FdBackedPathFlags;

    use super::*;
    use std::sync::{Arc, Mutex};

    struct FakePrompt {
        /// Queue of decisions to return.
        /// We use Arc<Mutex<>> to allow interior mutability in the immutable `ask` method.
        decisions: Arc<Mutex<Vec<Decision>>>,
        /// Record of asked paths for verification
        asked_paths: Arc<Mutex<Vec<(PathBuf, Permissions)>>>,
    }

    impl FakePrompt {
        fn new(decisions: Vec<Decision>) -> Self {
            Self {
                decisions: Arc::new(Mutex::new(decisions)),
                asked_paths: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl UserPrompt for FakePrompt {
        fn ask(&self, path: &Path, perms: Permissions) -> Decision {
            self.asked_paths
                .lock()
                .unwrap()
                .push((path.to_path_buf(), perms));
            let mut decisions = self.decisions.lock().unwrap();
            if decisions.is_empty() {
                panic!("FakePrompt: Unexpected call to ask() for {:?}", path);
            }
            decisions.remove(0)
        }
    }

    fn fd_path(path: &Path) -> FdBackedPath {
        FdBackedPath::open(path, FdBackedPathFlags::NONE).unwrap()
    }

    #[test]
    fn test_base_rules_allow_access() {
        let temp = tempfile::tempdir().unwrap();
        let file_path = temp.path().join("allowed.txt");
        std::fs::write(&file_path, "content").unwrap();

        // Base rule allows READ
        let base_rules = RuleSet {
            rules: vec![Rule::Allow(Permissions::READ, file_path.clone())],
        };

        // No decisions needed because prompt shouldn't be called
        let prompt = FakePrompt::new(vec![]);
        let policy = InteractivePolicy::new(base_rules, prompt);

        let fd_path = fd_path(&file_path);
        assert!(policy.allows_path(&fd_path, Permissions::READ));
    }

    #[test]
    fn test_prompt_allow_adds_rule() {
        let temp = tempfile::tempdir().unwrap();
        let file_path = temp.path().join("foo.txt");
        std::fs::write(&file_path, "content").unwrap();

        let base_rules = RuleSet::default();
        let prompt = FakePrompt::new(vec![Decision::Allow(Rule::Allow(
            Permissions::READ,
            file_path.clone(),
        ))]);
        let policy = InteractivePolicy::new(base_rules, prompt);

        let fd_path = fd_path(&file_path);

        // First call triggers prompt
        assert!(policy.allows_path(&fd_path, Permissions::READ));

        // Second call should NOT trigger prompt (dynamic rule used)
        assert!(policy.allows_path(&fd_path, Permissions::READ));
    }

    #[test]
    fn test_prompt_deny_updates_cache() {
        let temp = tempfile::tempdir().unwrap();
        let file_path = temp.path().join("bar.txt");
        std::fs::write(&file_path, "content").unwrap();

        let base_rules = RuleSet::default();
        let prompt = FakePrompt::new(vec![Decision::Deny(file_path.clone(), Permissions::WRITE)]);
        let policy = InteractivePolicy::new(base_rules, prompt);

        let fd_path = fd_path(&file_path);

        // First call triggers prompt, returns false
        assert!(!policy.allows_path(&fd_path, Permissions::WRITE));

        // Second call should NOT trigger prompt (cache used)
        assert!(!policy.allows_path(&fd_path, Permissions::WRITE));
    }

    #[test]
    fn test_get_allowed_perms_combines_rules() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("dir");
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("file");
        std::fs::write(&file, "").unwrap();

        // Base allows READ
        let base_rules = RuleSet {
            rules: vec![Rule::Allow(Permissions::READ, dir.clone())],
        };

        // User allows WRITE dynamically
        let prompt = FakePrompt::new(vec![Decision::Allow(Rule::Allow(
            Permissions::WRITE,
            dir.clone(),
        ))]);
        let policy = InteractivePolicy::new(base_rules, prompt);

        let fd_path = fd_path(&file);

        // Trigger the dynamic rule addition by checking WRITE access
        assert!(policy.allows_path(&fd_path, Permissions::WRITE));

        // Now check combined permissions
        let perms = policy.get_allowed_perms(&fd_path);
        assert!(perms.contains(Permissions::READ));
        assert!(perms.contains(Permissions::WRITE));
    }

    #[test]
    fn test_check_broader_permissions() {
        let temp = tempfile::tempdir().unwrap();
        let base_file = temp.path().join("base");
        let target_file = temp.path().join("target");
        std::fs::write(&base_file, "").unwrap();
        std::fs::write(&target_file, "").unwrap();

        let base_rules = RuleSet {
            rules: vec![Rule::Allow(Permissions::READ, base_file.clone())],
        };

        // User allows READ on target dynamically
        let prompt = FakePrompt::new(vec![Decision::Allow(Rule::Allow(
            Permissions::READ,
            target_file.clone(),
        ))]);
        let policy = InteractivePolicy::new(base_rules, prompt);

        let fd_base = fd_path(&base_file);
        let fd_target = fd_path(&target_file);

        // First, checking access on target to populate dynamic rules
        assert!(policy.allows_path(&fd_target, Permissions::READ));

        // Now check broader permissions: base(READ) vs target(READ) -> True
        assert!(policy.left_allows_right_permissions(&fd_base, &fd_target));
    }

    #[test]
    fn test_prompt_allow_parent() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("parent");
        std::fs::create_dir(&dir).unwrap();
        let file1 = dir.join("child1");
        let file2 = dir.join("child2");
        std::fs::write(&file1, "").unwrap();
        std::fs::write(&file2, "").unwrap();

        let base_rules = RuleSet::default();
        // User chooses to allow parent directory
        let prompt = FakePrompt::new(vec![Decision::Allow(Rule::Allow(
            Permissions::READ,
            dir.clone(),
        ))]);
        let policy = InteractivePolicy::new(base_rules, prompt);

        let fd1 = fd_path(&file1);
        let fd2 = fd_path(&file2);

        // Check file1 -> prompt -> allows parent
        assert!(policy.allows_path(&fd1, Permissions::READ));

        // Check file2 -> should be allowed via dynamic parent rule
        assert!(policy.allows_path(&fd2, Permissions::READ));
    }
}

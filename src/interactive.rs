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
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};

/// A user's decision for a requested sandbox access.
#[derive(Debug, Clone)]
pub enum Decision {
    /// Allow only the current access without adding a persistent rule.
    AllowOnce,
    /// Allow the request by adding the contained rule.
    Allow(Rule),
    /// Deny only the current access without caching the denial.
    DenyOnce,
    /// Deny the request for the contained path and permissions.
    Deny(PathBuf, Permissions),
}

/// Interface used by interactive policy code to ask for a user decision.
pub trait UserPrompt: Send + Sync {
    /// Ask whether `path` should be allowed with `perms`.
    fn ask(&self, path: &Path, perms: Permissions) -> Decision;
}

/// A prompt decision that applies to all future access requests.
#[derive(Debug, Clone, Copy)]
pub enum GlobalDecision {
    /// Allow all future access requests.
    AllowAll,
    /// Deny all future access requests.
    DenyAll,
}

/// Response sent from a prompt renderer back to the monitor thread.
pub struct PromptResult {
    /// Decision to apply to the current request.
    pub decision: Decision,
    /// Optional global decision to cache for later requests.
    pub global_decision: Option<GlobalDecision>,
}

/// Request sent from the monitor thread to the prompt renderer.
pub struct PromptRequest {
    /// Path whose access needs a decision.
    pub path: PathBuf,
    /// Permissions requested for `path`.
    pub perms: Permissions,
    /// Channel used to return the prompt result.
    pub response_tx: mpsc::Sender<PromptResult>,
}

/// UserPrompt implementation that delegates prompt rendering to another thread.
pub struct ProxyPrompt {
    request_tx: mpsc::Sender<PromptRequest>,
    global_decision: Arc<Mutex<Option<GlobalDecision>>>,
}

impl ProxyPrompt {
    /// Create a prompt handle backed by a request channel.
    pub fn new(
        request_tx: mpsc::Sender<PromptRequest>,
        global_decision: Arc<Mutex<Option<GlobalDecision>>>,
    ) -> Self {
        Self {
            request_tx,
            global_decision,
        }
    }
}

impl UserPrompt for ProxyPrompt {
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

        let (response_tx, response_rx) = mpsc::channel();
        let request = PromptRequest {
            path: path.to_path_buf(),
            perms,
            response_tx,
        };

        if self.request_tx.send(request).is_err() {
            return Decision::Deny(path.to_path_buf(), perms);
        }

        match response_rx.recv() {
            Ok(result) => {
                if let Some(global_decision) = result.global_decision {
                    *self.global_decision.lock().unwrap() = Some(global_decision);
                }
                result.decision
            }
            Err(_) => Decision::Deny(path.to_path_buf(), perms),
        }
    }
}

struct InteractiveState {
    dynamic_rules: RuleSet,
    denied_cache: HashSet<(PathBuf, Permissions)>,
}

/// Interactive sandbox policy that combines static rules with prompt decisions.
pub struct InteractivePolicy<P> {
    base_rules: RuleSet,
    state: Mutex<InteractiveState>,
    prompt: P,
    exporter: Option<FileRuleExporter>,
}

impl<P: UserPrompt> InteractivePolicy<P> {
    /// Create a policy with immutable base rules and a prompt implementation.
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

    /// Configure a file exporter for rules accepted during interactive prompts.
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
            Decision::AllowOnce => true,
            Decision::Allow(rule) => {
                state.dynamic_rules.rules.push(rule);
                self.export_rules(&state);
                true
            }
            Decision::DenyOnce => false,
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
    fn test_prompt_allow_once_does_not_add_rule() {
        let temp = tempfile::tempdir().unwrap();
        let file_path = temp.path().join("allow-once.txt");
        std::fs::write(&file_path, "content").unwrap();

        let base_rules = RuleSet::default();
        let prompt = FakePrompt::new(vec![
            Decision::AllowOnce,
            Decision::Deny(file_path.clone(), Permissions::READ),
        ]);
        let asked_paths = prompt.asked_paths.clone();
        let policy = InteractivePolicy::new(base_rules, prompt);
        let fd_path = fd_path(&file_path);

        assert!(policy.allows_path(&fd_path, Permissions::READ));
        assert!(!policy.allows_path(&fd_path, Permissions::READ));
        assert_eq!(asked_paths.lock().unwrap().len(), 2);
    }

    #[test]
    fn test_prompt_deny_once_does_not_update_cache() {
        let temp = tempfile::tempdir().unwrap();
        let file_path = temp.path().join("deny-once.txt");
        std::fs::write(&file_path, "content").unwrap();

        let base_rules = RuleSet::default();
        let prompt = FakePrompt::new(vec![Decision::DenyOnce, Decision::AllowOnce]);
        let asked_paths = prompt.asked_paths.clone();
        let policy = InteractivePolicy::new(base_rules, prompt);
        let fd_path = fd_path(&file_path);

        assert!(!policy.allows_path(&fd_path, Permissions::READ));
        assert!(policy.allows_path(&fd_path, Permissions::READ));
        assert_eq!(asked_paths.lock().unwrap().len(), 2);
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

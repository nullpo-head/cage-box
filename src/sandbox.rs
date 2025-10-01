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

use crate::rules::{Permissions, Rule as AppRule, RuleSet};
use anyhow::{Context, Result, bail};
use enumflags2::BitFlags;
use landlock::{
    ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr, path_beneath_rules,
};

fn to_landlock_access(perms: Permissions, abi: &ABI) -> BitFlags<AccessFs> {
    let mut access = BitFlags::<AccessFs>::empty();
    if perms.contains(Permissions::READ) {
        access.insert(AccessFs::from_read(*abi));
    }
    if perms.contains(Permissions::WRITE) {
        access.insert(AccessFs::from_write(*abi));
    }
    if perms.contains(Permissions::EXECUTE) {
        access.insert(AccessFs::Execute);
    }
    access
}

pub fn apply(ruleset: &RuleSet) -> Result<()> {
    let abi = ABI::V1;
    let ruleset_builder = match Ruleset::default().handle_access(AccessFs::from_all(abi)) {
        Ok(r) => r,
        Err(e) => {
            bail!(
                "Landlock not available or failed to configure access mask: {}",
                e
            );
        }
    };

    let mut rules: Vec<Result<landlock::PathBeneath<_>, _>> = Vec::new();
    for rule in &ruleset.rules {
        let AppRule::Allow(perms, path) = rule;
        let access = to_landlock_access(*perms, &abi);
        // Note path_beneath_rules will ignore unreadable/unopenable paths, which is OK
        for entry in path_beneath_rules(std::iter::once(path.as_path()), access) {
            if let Err(e) = &entry {
                bail!("Failed to prepare landlock path {:?}: {}", path, e);
            }
            rules.push(entry);
        }
    }

    let created = ruleset_builder
        .create()
        .with_context(|| "Failed to create landlock ruleset")?;
    let after_add = created
        .add_rules(rules.into_iter())
        .with_context(|| "Failed to add landlock rules")?;
    after_add.restrict_self()?;

    Ok(())
}

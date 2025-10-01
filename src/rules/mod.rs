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

use anyhow::{Result, anyhow, bail};
use bitflags::bitflags;
use std::env;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Permissions: u32 {
        const READ = 1 << 0;
        const WRITE = 1 << 1;
        const EXECUTE = 1 << 2;
    }
}

impl FromStr for Permissions {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut perms = Permissions::empty();
        for c in s.chars() {
            match c {
                'r' => perms.insert(Permissions::READ),
                'w' => perms.insert(Permissions::WRITE),
                'x' => perms.insert(Permissions::EXECUTE),
                _ => return Err(anyhow!("Invalid permission character: {}", c)),
            }
        }
        Ok(perms)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    Allow(Permissions, std::path::PathBuf),
}

#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
}

pub trait PathResolver {
    fn home_dir(&self) -> Option<PathBuf>;
    fn system_bins(&self) -> Vec<PathBuf>;
    fn system_libs(&self) -> Vec<PathBuf>;
}

pub struct SystemResolver;

impl PathResolver for SystemResolver {
    fn home_dir(&self) -> Option<PathBuf> {
        env::var("HOME").ok().map(PathBuf::from)
    }

    fn system_bins(&self) -> Vec<PathBuf> {
        vec!["/bin", "/usr/bin", "/usr/local/bin"]
            .into_iter()
            .map(PathBuf::from)
            .collect()
    }

    fn system_libs(&self) -> Vec<PathBuf> {
        vec!["/lib", "/usr/lib", "/usr/local/lib"]
            .into_iter()
            .map(PathBuf::from)
            .collect()
    }
}

pub fn expand_path(path: &str, resolver: &dyn PathResolver) -> Result<Vec<PathBuf>> {
    let path_obj = Path::new(path);
    let mut components = path_obj.components();

    if path_obj
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(anyhow!("Path cannot contain '.."));
    }

    let mut base_paths: Vec<PathBuf> = vec![];

    if let Some(first_comp) = components.next() {
        match first_comp {
            Component::Normal(os_str) => {
                let first_part = os_str
                    .to_str()
                    .ok_or_else(|| anyhow!("Invalid path component"))?;
                if first_part.starts_with("~") {
                    if first_part != "~" {
                        return Err(anyhow!("'~' must be the entire first component"));
                    }
                    base_paths.push(resolver.home_dir().ok_or_else(|| anyhow!("HOME not set"))?);
                } else if first_part.starts_with("%") {
                    let var = &first_part[1..];
                    let resolved = match var {
                        "home" => resolver.home_dir().map_or(vec![], |p| vec![p]),
                        "system_bins" => resolver.system_bins(),
                        "system_libs" => resolver.system_libs(),
                        _ => return Err(anyhow!("Unknown variable: %{}", var)),
                    };
                    if resolved.is_empty() {
                        return Err(anyhow!("Variable %{} could not be resolved", var));
                    }
                    base_paths.extend(resolved);
                } else {
                    base_paths.push(first_comp.as_os_str().into());
                }
            }
            Component::CurDir | Component::RootDir => {
                base_paths.push(first_comp.as_os_str().into());
            }
            _ => bail!("Invalid path component: {:?}", first_comp),
        }
    } else {
        return Ok(vec![]);
    }

    for comp in components {
        if let Component::Normal(os_str) = comp {
            if os_str.to_str().unwrap_or("").contains('%') {
                return Err(anyhow!("'%' can only be used at the beginning of a path"));
            }
        }
        for p in &mut base_paths {
            p.push(comp.as_os_str());
        }
    }

    Ok(base_paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockResolver {
        home: Option<PathBuf>,
        bins: Vec<PathBuf>,
        libs: Vec<PathBuf>,
    }

    impl PathResolver for MockResolver {
        fn home_dir(&self) -> Option<PathBuf> {
            self.home.clone()
        }
        fn system_bins(&self) -> Vec<PathBuf> {
            self.bins.clone()
        }
        fn system_libs(&self) -> Vec<PathBuf> {
            self.libs.clone()
        }
    }

    #[test]
    fn test_permission_parsing() {
        assert_eq!(Permissions::from_str("r").unwrap(), Permissions::READ);
        assert_eq!(Permissions::from_str("w").unwrap(), Permissions::WRITE);
        assert_eq!(Permissions::from_str("x").unwrap(), Permissions::EXECUTE);
    }

    #[test]
    fn test_expand_path() {
        let resolver = MockResolver {
            home: Some(PathBuf::from("/home/test")),
            bins: vec![PathBuf::from("/bin"), PathBuf::from("/usr/bin")],
            libs: vec![PathBuf::from("/lib")],
        };

        assert_eq!(
            expand_path("~", &resolver).unwrap(),
            vec![PathBuf::from("/home/test")]
        );
        assert_eq!(
            expand_path("~/foo", &resolver).unwrap(),
            vec![PathBuf::from("/home/test/foo")]
        );
        assert_eq!(
            expand_path("%home/foo/bar", &resolver).unwrap(),
            vec![PathBuf::from("/home/test/foo/bar")]
        );
        assert_eq!(
            expand_path("%system_bins/foo", &resolver).unwrap(),
            vec![PathBuf::from("/bin/foo"), PathBuf::from("/usr/bin/foo")]
        );
        assert_eq!(
            expand_path("%system_libs/bar", &resolver).unwrap(),
            vec![PathBuf::from("/lib/bar")]
        );
        assert_eq!(
            expand_path("/foo/bar", &resolver).unwrap(),
            vec![PathBuf::from("/foo/bar")]
        );
    }

    #[test]
    fn test_invalid_expansions() {
        let resolver = MockResolver {
            home: Some(PathBuf::from("/home/test")),
            bins: vec![],
            libs: vec![],
        };
        assert!(expand_path("%", &resolver).is_err());
        assert!(expand_path("~foo", &resolver).is_err());
        assert!(expand_path("/foo/%bar", &resolver).is_err());
        assert!(expand_path("%unknown", &resolver).is_err());
        assert!(expand_path("foo/../bar", &resolver).is_err());
    }

    #[test]
    fn test_redundant_path() {
        let resolver = MockResolver {
            home: Some(PathBuf::from("/home/test")),
            bins: vec![PathBuf::from("/bin")],
            libs: vec![PathBuf::from("/lib")],
        };

        assert_eq!(
            expand_path("%system_bins//foo", &resolver).unwrap(),
            vec![PathBuf::from("/bin/foo")]
        );
        assert_eq!(
            expand_path("//foo/bar", &resolver).unwrap(),
            vec![PathBuf::from("/foo/bar")]
        );
    }
}

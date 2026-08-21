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
use anyhow::{Context, Result, anyhow, bail};
use bitflags::bitflags;
use log::{debug, error, trace};
use nix::NixPath;
use nix::fcntl::{OFlag, open, openat, readlinkat};
use nix::sys::stat::Mode;
use nix::sys::statfs;
use std::env;
use std::ffi::{CStr, CString, OsStr};
use std::fmt;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::OnceLock;

use crate::monitor::Policy;

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

impl fmt::Display for Permissions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return formatter.write_str("metadata");
        }

        let mut first = true;
        for (permission, name) in [
            (Permissions::READ, "read"),
            (Permissions::WRITE, "write"),
            (Permissions::EXECUTE, "execute"),
        ] {
            if self.contains(permission) {
                if !first {
                    formatter.write_str(", ")?;
                }
                formatter.write_str(name)?;
                first = false;
            }
        }

        Ok(())
    }
}

/// Represents a path but with an open file descriptor.  This struct is used to
/// evaluate rules for file paths to prevent TOCTOU issues.
///
/// Once it is created, a file descriptor that points to the given path is
/// internally kept open until dropped. This allows to refer to the same file
/// even if the same path is later deleted or replaced by a symlink after the
/// time of check.
#[derive(Debug)]
pub struct FdBackedPath {
    fd: OwnedFd,
    cpath: OnceLock<CString>,
}

const SYMLINK_MAX_RECURSION: u32 = 40;

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct FdBackedPathFlags: u32 {
        const NONE = 0;
        const SYMLINKS_NO_FOLLOW = 1 << 0;
    }
}

impl FdBackedPath {
    pub fn open<P>(path: &P, flags: FdBackedPathFlags) -> nix::Result<Self>
    where
        P: NixPath + ?Sized,
    {
        Self::open_for_target(
            path,
            flags,
            nix::unistd::getpid().as_raw() as u32,
            nix::unistd::gettid().as_raw() as u32,
        )
    }

    pub fn open_for_target<P>(
        path: &P,
        flags: FdBackedPathFlags,
        pid: u32,
        tid: u32,
    ) -> nix::Result<Self>
    where
        P: NixPath + ?Sized,
    {
        path.with_nix_path(|cstr| {
            let path_buf = Path::new(OsStr::from_bytes(cstr.to_bytes()));
            Self::open_at_for_target(None, path_buf, flags, pid, tid)
        })?
    }

    pub fn open_at_for_target(
        dirfd: Option<BorrowedFd<'_>>,
        path: &Path,
        flags: FdBackedPathFlags,
        pid: u32,
        tid: u32,
    ) -> nix::Result<Self> {
        let fd = Self::resolve_path(dirfd, path, flags, pid, tid, SYMLINK_MAX_RECURSION)?;
        Ok(Self {
            fd,
            cpath: OnceLock::new(),
        })
    }

    fn resolve_path(
        base_fd: Option<BorrowedFd<'_>>,
        path: &Path,
        flags: FdBackedPathFlags,
        pid: u32,
        tid: u32,
        recursion_limit: u32,
    ) -> nix::Result<OwnedFd> {
        if recursion_limit == 0 {
            return Err(nix::Error::ELOOP);
        }

        let mut current_fd = if path.is_absolute() {
            let fd = open("/", OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty())?;
            // SAFETY: fd is a valid file descriptor newly opened by nix::fcntl::open.
            unsafe { OwnedFd::from_raw_fd(fd) }
        } else if let Some(base) = base_fd {
            let fd = openat(
                Some(base.as_raw_fd()),
                ".",
                OFlag::O_PATH | OFlag::O_CLOEXEC,
                Mode::empty(),
            )?;
            // SAFETY: fd is a valid file descriptor newly opened by nix::fcntl::openat.
            unsafe { OwnedFd::from_raw_fd(fd) }
        } else {
            let fd = open(".", OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty())?;
            // SAFETY: fd is a valid file descriptor newly opened by nix::fcntl::open.
            unsafe { OwnedFd::from_raw_fd(fd) }
        };

        let components: Vec<_> = path.components().collect();
        for (i, comp) in components.iter().enumerate() {
            let is_last = i == components.len() - 1;
            match comp {
                Component::RootDir => continue,
                Component::CurDir => continue,
                Component::ParentDir => {
                    let fd = openat(
                        Some(current_fd.as_raw_fd()),
                        "..",
                        OFlag::O_PATH | OFlag::O_CLOEXEC,
                        Mode::empty(),
                    )?;
                    // SAFETY: fd is a valid file descriptor newly opened by nix::fcntl::openat.
                    current_fd = unsafe { OwnedFd::from_raw_fd(fd) };
                }
                Component::Normal(name) => {
                    let oflags = OFlag::O_PATH | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW;
                    let fd = openat(
                        Some(current_fd.as_raw_fd()),
                        Path::new(name),
                        oflags,
                        Mode::empty(),
                    )
                    .inspect_err(|e| debug!("openat failed for {:?}: {}", name, e))?;

                    // SAFETY: fd is a valid file descriptor newly opened by nix::fcntl::openat.
                    let fd = unsafe { OwnedFd::from_raw_fd(fd) };

                    if is_last && flags.contains(FdBackedPathFlags::SYMLINKS_NO_FOLLOW) {
                        current_fd = fd;
                        continue;
                    }
                    let stat = nix::sys::stat::fstat(fd.as_raw_fd())?;
                    let is_symlink = nix::sys::stat::SFlag::from_bits_truncate(stat.st_mode)
                        .contains(nix::sys::stat::SFlag::S_IFLNK);
                    if !is_symlink {
                        current_fd = fd;
                        continue;
                    }

                    let target_os_str = readlinkat(Some(fd.as_raw_fd()), "")
                        .inspect_err(|e| debug!("readlinkat failed for {:?}: {}", name, e))?;
                    let mut target_path = PathBuf::from(target_os_str);

                    // Magic link translation
                    let fs_stat = statfs::fstatfs(&fd).map_err(|e| {
                        debug!("fstatfs failed for {:?}: {}", name, e);
                        e
                    })?;

                    if fs_stat.filesystem_type() == statfs::PROC_SUPER_MAGIC {
                        if *name == "self" {
                            target_path = PathBuf::from(format!("{}", pid));
                        } else if *name == "thread-self" {
                            target_path = PathBuf::from(format!("{}/task/{}", pid, tid));
                        } else if is_proc_pseudo_path(target_path.as_os_str().as_bytes()) {
                            let followed_fd = openat(
                                Some(current_fd.as_raw_fd()),
                                Path::new(name),
                                OFlag::O_PATH | OFlag::O_CLOEXEC,
                                Mode::empty(),
                            )?;
                            // SAFETY: followed_fd is a valid file descriptor newly opened by nix::fcntl::openat.
                            current_fd = unsafe { OwnedFd::from_raw_fd(followed_fd) };
                            continue;
                        }
                    }

                    // Resolve symlink target recursively
                    let resolved_fd = Self::resolve_path(
                        Some(current_fd.as_fd()),
                        &target_path,
                        flags,
                        pid,
                        tid,
                        recursion_limit - 1,
                    )?;
                    current_fd = resolved_fd;
                }
                Component::Prefix(_) => {
                    error!("should not be reachable to Prefix");
                    return Err(nix::Error::ENOENT);
                }
            }
        }
        Ok(current_fd)
    }
}

fn is_proc_pseudo_path(bytes: &[u8]) -> bool {
    bytes.ends_with(b" (deleted)")
        || bytes.starts_with(b"pipe:[")
        || bytes.starts_with(b"socket:[")
        || bytes.starts_with(b"anon_inode:")
        || (!bytes.starts_with(b"/") && bytes.contains(&b':'))
}

impl FdBackedPath {
    /// Returns a parent directory's path and the filename component.
    pub fn parent(&self) -> Result<(Self, CString)> {
        let actual_path = std::fs::read_link(&self.path()).with_context(|| {
            format!(
                "Failed to read_link a path of FdBackedPath: {:?}",
                &self.path()
            )
        })?;
        let parent = FdBackedPath::open(
            actual_path.parent().unwrap_or(Path::new("/")),
            FdBackedPathFlags::SYMLINKS_NO_FOLLOW,
        )
        .with_context(|| {
            format!(
                "Failed to open a parent ({:?}) as FdBackedPath",
                actual_path.parent()
            )
        })?;
        let filename = match actual_path.file_name() {
            Some(os_str) => CString::new(os_str.as_bytes()).with_context(|| {
                format!("actual_path {actual_path:?} results in a CString error")
            })?,
            None if actual_path == Path::new("/") => {
                CString::new("/").expect("[BUG] '/' should be able to be a CString")
            }
            None => bail!("file_name of '{actual_path:?}' is None"),
        };
        Ok((parent, filename))
    }

    /// Returns a `PathBuf` to the path of the opened file descriptor of this
    /// `FdBackedPath` points to.  Be careful about the TOCTOU problem; the
    /// actual destination the FD points to can change at anytime after
    /// `destination` is called, so there is no guarantee that the result
    /// `PathBuf` is valid.
    pub fn destination(&self) -> Result<PathBuf> {
        // The kernel makes fd/X point to the actual file unless we used
        // O_NOFOLLOW when opening the fd. So we can just read the link once.
        Ok(std::fs::read_link(self.path())?)
    }

    pub fn path(&self) -> &Path {
        let cpath = self.cpath();
        let os_str = OsStr::from_bytes(cpath.to_bytes());
        os_str.as_ref()
    }

    pub fn cpath(&self) -> &CStr {
        self.cpath.get_or_init(|| {
            CString::new(format!(
                "/proc/{}/fd/{}",
                nix::unistd::getpid().as_raw(),
                self.fd.as_raw_fd()
            ))
            .expect("Cstring conversion failed")
        })
    }

    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    Allow(Permissions, std::path::PathBuf),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
}

impl RuleSet {
    pub fn allows_path(&self, path: &FdBackedPath, perms: Permissions) -> bool {
        for rule in &self.rules {
            if rule.allows_path(path, perms) {
                trace!(
                    "Path {:?} allowed by rule {:?}",
                    std::fs::read_link(path.path()).ok(),
                    rule
                );
                return true;
            }
        }
        debug!(
            "Path {:?} not allowed by any rule",
            std::fs::read_link(path.path()).ok()
        );
        false
    }

    fn get_allowed_perms(&self, path: &FdBackedPath) -> Permissions {
        let mut result = Permissions::empty();
        let destination = match path.destination() {
            Ok(dest) => dest,
            Err(_) => return Permissions::empty(),
        };
        for rule in &self.rules {
            result.set(rule.get_allowed_perms(&destination), true);
        }
        result
    }
}

impl Policy for RuleSet {
    fn allows_path(&self, path: &FdBackedPath, perms: Permissions) -> bool {
        self.allows_path(path, perms)
    }

    fn get_allowed_perms(&self, path: &FdBackedPath) -> Permissions {
        self.get_allowed_perms(path)
    }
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

const CONST_HOME: &str = "home";
const CONST_SYSBINS: &str = "system_bins";
const CONST_SYSLIBS: &str = "system_libs";
pub const PATH_CONSTANTS: [&str; 3] = [CONST_HOME, CONST_SYSBINS, CONST_SYSLIBS];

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
                        CONST_HOME => resolver.home_dir().map_or(vec![], |p| vec![p]),
                        CONST_SYSBINS => resolver.system_bins(),
                        CONST_SYSLIBS => resolver.system_libs(),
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

impl Rule {
    /// Create Allow rules from a path specification and permissions.
    ///
    /// The `path_spec` may include `~`, `%home`, `%system_bins`, `%system_libs`,
    /// and relative or absolute paths. This expands the spec via `expand_path`
    /// and then canonicalizes each expanded path (absolute, symlink-free).
    pub fn allow_from_path(
        perms: Permissions,
        path_spec: &str,
        resolver: &dyn PathResolver,
    ) -> Result<Vec<Rule>> {
        let paths = expand_path(path_spec, resolver)?;
        let cwd = env::current_dir()?;
        let mut rules = Vec::with_capacity(paths.len());
        for p in paths {
            let abs = if p.is_absolute() { p } else { cwd.join(p) };
            let canon = std::fs::canonicalize(&abs)?;
            rules.push(Rule::Allow(perms, canon));
        }
        Ok(rules)
    }

    pub fn allows_path(&self, path: &FdBackedPath, perms: Permissions) -> bool {
        match self {
            Rule::Allow(rule_perms, rule_path) => {
                trace!(
                    "Checking rule {:?} against path {:?}",
                    self,
                    std::fs::read_link(path.path())
                );
                if !rule_perms.contains(perms) {
                    return false;
                }
                match path.destination() {
                    Ok(real) => real.starts_with(rule_path),
                    Err(_) => false,
                }
            }
        }
    }

    fn get_allowed_perms(&self, path: &Path) -> Permissions {
        match self {
            Rule::Allow(rule_perms, rule_path) => {
                if path.starts_with(rule_path) {
                    return *rule_perms;
                }
            }
        }
        Permissions::empty()
    }
}

#[cfg(test)]
mod tests {
    use crate::sys_util::CurrentDirectoryGuard;

    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::Path;
    use tempfile::TempDir;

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
    fn test_permission_display() {
        assert_eq!(Permissions::empty().to_string(), "metadata");
        assert_eq!(Permissions::READ.to_string(), "read");
        assert_eq!(
            (Permissions::READ | Permissions::WRITE | Permissions::EXECUTE).to_string(),
            "read, write, execute"
        );
    }

    #[test]
    fn test_fdbackedpath_parent_returns_parent_and_filename() {
        let tmpdir = TempDir::new().unwrap();
        let nested_dir = tmpdir.path().join("nested");
        fs::create_dir_all(&nested_dir).unwrap();
        let file = nested_dir.join("file.txt");
        fs::write(&file, b"test").unwrap();

        let path = FdBackedPath::open(&file, FdBackedPathFlags::NONE).unwrap();
        let (parent, filename) = path.parent().unwrap();

        let resolved_parent = std::fs::read_link(parent.path()).unwrap();
        assert_eq!(resolved_parent, nested_dir);
        assert_eq!(filename.to_bytes(), b"file.txt");
    }

    #[test]
    fn test_fdbackedpath_parent_handles_root() {
        let root = FdBackedPath::open(Path::new("/"), FdBackedPathFlags::NONE).unwrap();
        let (parent, filename) = root.parent().unwrap();

        let resolved_parent = std::fs::read_link(parent.path()).unwrap();
        assert_eq!(resolved_parent, PathBuf::from("/"));
        assert_eq!(filename.to_bytes(), b"/");
    }

    #[test]
    fn test_fdbackedpath_parent_resolves_symlink_target() {
        let tmpdir = TempDir::new().unwrap();
        let real_dir = tmpdir.path().join("real");
        fs::create_dir_all(&real_dir).unwrap();
        let target = real_dir.join("file.txt");
        fs::write(&target, b"data").unwrap();
        let link = tmpdir.path().join("link.txt");
        symlink(&target, &link).unwrap();

        let path = FdBackedPath::open(&link, FdBackedPathFlags::NONE).unwrap();
        let (parent, filename) = path.parent().unwrap();

        let resolved_parent = std::fs::read_link(parent.path()).unwrap();
        assert_eq!(resolved_parent, real_dir);
        assert_eq!(filename.to_bytes(), b"file.txt");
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

    // New tests for Rule::allow_from_path canonicalization
    #[test]
    fn test_rule_allow_from_path_canonicalizes_relative_and_symlink() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        // Prepare relative tree under CWD
        let rel_dir = root.join("rel/dir");
        fs::create_dir_all(&rel_dir).unwrap();
        let rel_target = root.join("rel/target");
        fs::create_dir_all(&rel_target).unwrap();
        let rel_link = root.join("rel/link");
        symlink(&rel_target, &rel_link).unwrap();

        let resolver = MockResolver {
            home: Some(root.join("home/test")),
            bins: vec![],
            libs: vec![],
        };

        let _guard = CurrentDirectoryGuard::new_with_cwd(root);

        // Relative path canonicalization via allow_from_path
        let rules = Rule::allow_from_path(Permissions::READ, "rel/dir", &resolver).unwrap();
        assert_eq!(
            rules,
            vec![Rule::Allow(
                Permissions::READ,
                std::fs::canonicalize(&rel_dir).unwrap()
            )]
        );

        // Relative symlink canonicalization
        let rules = Rule::allow_from_path(Permissions::READ, "rel/link", &resolver).unwrap();
        assert_eq!(
            rules,
            vec![Rule::Allow(
                Permissions::READ,
                std::fs::canonicalize(&rel_link).unwrap()
            )]
        );
    }

    #[test]
    fn test_rule_allow_from_path_handles_variables_and_multiple_paths() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        // Mock home
        let home = root.join("home/test");
        fs::create_dir_all(home.join("foo/bar")).unwrap();

        // Mock bins
        let bin1 = root.join("bin");
        let bin2 = root.join("usr/bin");
        fs::create_dir_all(bin1.join("foo")).unwrap();
        fs::create_dir_all(bin2.join("foo")).unwrap();

        let resolver = MockResolver {
            home: Some(home.clone()),
            bins: vec![bin1.clone(), bin2.clone()],
            libs: vec![],
        };

        // %home expansion
        let rules = Rule::allow_from_path(Permissions::READ, "%home/foo/bar", &resolver).unwrap();
        assert_eq!(
            rules,
            vec![Rule::Allow(
                Permissions::READ,
                std::fs::canonicalize(home.join("foo/bar")).unwrap()
            )]
        );

        // %system_bins expansion returns two rules
        let rules =
            Rule::allow_from_path(Permissions::READ, "%system_bins/foo", &resolver).unwrap();
        assert_eq!(
            rules,
            vec![
                Rule::Allow(
                    Permissions::READ,
                    std::fs::canonicalize(bin1.join("foo")).unwrap()
                ),
                Rule::Allow(
                    Permissions::READ,
                    std::fs::canonicalize(bin2.join("foo")).unwrap()
                ),
            ]
        );
    }

    #[test]
    fn test_allows_path_basic_perms() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let dir = root.join("allowed/dir");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("file.txt");
        fs::write(&file, b"hi").unwrap();

        let resolver = MockResolver {
            home: None,
            bins: vec![],
            libs: vec![],
        };
        let rules = Rule::allow_from_path(
            Permissions::READ | Permissions::WRITE,
            root.join("allowed").to_str().unwrap(),
            &resolver,
        )
        .unwrap();
        let rule = rules.into_iter().next().unwrap();
        let path = FdBackedPath::open(&file, FdBackedPathFlags::NONE).unwrap();
        assert!(rule.allows_path(&path, Permissions::READ));
        assert!(rule.allows_path(&path, Permissions::WRITE));
        assert!(!rule.allows_path(&path, Permissions::EXECUTE));
    }

    #[test]
    fn test_allows_path_symlink_inside_allowed() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let real = root.join("real");
        fs::create_dir_all(real.join("sub")).unwrap();
        let target = real.join("sub/file.txt");
        fs::write(&target, "").unwrap();
        let alias = root.join("alias");
        symlink(&real, &alias).unwrap();

        let resolver = MockResolver {
            home: None,
            bins: vec![],
            libs: vec![],
        };
        let rules =
            Rule::allow_from_path(Permissions::READ, real.to_str().unwrap(), &resolver).unwrap();
        let rule = rules.into_iter().next().unwrap();

        // Symlink path should resolve to real path and be allowed
        let path_via_alias = alias.join("sub/file.txt");
        let path = FdBackedPath::open(&path_via_alias, FdBackedPathFlags::NONE).unwrap();
        assert!(rule.allows_path(&path, Permissions::READ));
    }

    #[test]
    fn test_allows_path_symlink_escape_denied() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let allowed = root.join("allowed");
        fs::create_dir_all(&allowed).unwrap();
        let outside = root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let secret = outside.join("secret.txt");
        fs::write(&secret, "").unwrap();

        let link = allowed.join("link_to_outside");
        symlink(&outside, &link).unwrap();

        let resolver = MockResolver {
            home: None,
            bins: vec![],
            libs: vec![],
        };
        let rules =
            Rule::allow_from_path(Permissions::READ, allowed.to_str().unwrap(), &resolver).unwrap();
        let rule = rules.into_iter().next().unwrap();

        let path_via_link = link.join("secret.txt");
        let path = FdBackedPath::open(&path_via_link, FdBackedPathFlags::NONE).unwrap();
        assert!(!rule.allows_path(&path, Permissions::READ));
    }

    #[test]
    fn test_allows_path_file_specific() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let file = root.join("exact.txt");
        fs::write(&file, "").unwrap();

        let resolver = MockResolver {
            home: None,
            bins: vec![],
            libs: vec![],
        };
        let rules =
            Rule::allow_from_path(Permissions::READ, file.to_str().unwrap(), &resolver).unwrap();
        let rule = rules.into_iter().next().unwrap();
        let path = FdBackedPath::open(&file, FdBackedPathFlags::NONE).unwrap();
        assert!(rule.allows_path(&path, Permissions::READ));
        let other = root.join("other.txt");
        fs::write(&other, b"no").unwrap();
        let path = FdBackedPath::open(&other, FdBackedPathFlags::NONE).unwrap();
        assert!(!rule.allows_path(&path, Permissions::READ));
    }

    #[test]
    fn test_left_allows_right_permissions_superset_perms() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let base_dir = root.join("base");
        let compare_dir = root.join("compare");
        fs::create_dir_all(&base_dir).unwrap();
        fs::create_dir_all(&compare_dir).unwrap();

        let base_file = base_dir.join("base.txt");
        let compare_file = compare_dir.join("compare.txt");
        fs::write(&base_file, b"base").unwrap();
        fs::write(&compare_file, b"compare").unwrap();

        let ruleset = RuleSet {
            rules: vec![
                Rule::Allow(
                    Permissions::READ | Permissions::WRITE,
                    fs::canonicalize(&base_dir).unwrap(),
                ),
                Rule::Allow(Permissions::READ, fs::canonicalize(&compare_dir).unwrap()),
            ],
        };

        let base_fd = FdBackedPath::open(&base_file, FdBackedPathFlags::NONE).unwrap();
        let compare_fd = FdBackedPath::open(&compare_file, FdBackedPathFlags::NONE).unwrap();

        assert!(ruleset.left_allows_right_permissions(&base_fd, &compare_fd));
    }

    #[test]
    fn test_left_allows_right_permissions_missing_permission() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let base_dir = root.join("base");
        let compare_dir = root.join("compare");
        fs::create_dir_all(&base_dir).unwrap();
        fs::create_dir_all(&compare_dir).unwrap();

        let base_file = base_dir.join("base.txt");
        let compare_file = compare_dir.join("compare.txt");
        fs::write(&base_file, b"base").unwrap();
        fs::write(&compare_file, b"compare").unwrap();

        let ruleset = RuleSet {
            rules: vec![
                Rule::Allow(Permissions::READ, fs::canonicalize(&base_dir).unwrap()),
                Rule::Allow(
                    Permissions::READ | Permissions::WRITE,
                    fs::canonicalize(&compare_dir).unwrap(),
                ),
            ],
        };

        let base_fd = FdBackedPath::open(&base_file, FdBackedPathFlags::NONE).unwrap();
        let compare_fd = FdBackedPath::open(&compare_file, FdBackedPathFlags::NONE).unwrap();

        assert!(!ruleset.left_allows_right_permissions(&base_fd, &compare_fd));
    }

    #[test]
    fn test_left_allows_right_permissions_combines_multiple_rules() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let parent_dir = root.join("parent");
        let nested_dir = parent_dir.join("nested");
        fs::create_dir_all(&nested_dir).unwrap();

        let parent_file = parent_dir.join("parent.txt");
        let nested_file = nested_dir.join("nested.txt");
        fs::write(&parent_file, b"parent").unwrap();
        fs::write(&nested_file, b"nested").unwrap();

        let ruleset = RuleSet {
            rules: vec![
                Rule::Allow(Permissions::READ, fs::canonicalize(&parent_dir).unwrap()),
                Rule::Allow(Permissions::WRITE, fs::canonicalize(&nested_dir).unwrap()),
            ],
        };

        let parent_fd = FdBackedPath::open(&parent_file, FdBackedPathFlags::NONE).unwrap();
        let nested_fd = FdBackedPath::open(&nested_file, FdBackedPathFlags::NONE).unwrap();

        assert!(ruleset.left_allows_right_permissions(&nested_fd, &parent_fd));
    }

    #[test]
    fn test_fdbackedpath_resolves_proc_self() {
        let pid = nix::unistd::getpid().as_raw() as u32;
        let tid = nix::unistd::gettid().as_raw() as u32;

        // Resolving /proc/self/exe should point to the current executable
        let path = FdBackedPath::open_for_target(
            Path::new("/proc/self/exe"),
            FdBackedPathFlags::NONE,
            pid,
            tid,
        )
        .unwrap();
        let dest = path.destination().unwrap();
        let expected = std::fs::read_link("/proc/self/exe").unwrap();
        assert_eq!(dest, expected);
    }

    #[test]
    fn test_fdbackedpath_resolves_proc_self_for_other_pid() {
        // We can't easily test other PIDs without forking, but we can test that
        // it translates "self" to the provided PID.
        let path =
            FdBackedPath::open_for_target(Path::new("/proc/self"), FdBackedPathFlags::NONE, 1, 1)
                .unwrap();
        let dest = path.destination().unwrap();
        assert_eq!(dest, Path::new("/proc/1"));
    }

    #[test]
    fn test_fdbackedpath_resolves_proc_thread_self() {
        let pid = nix::unistd::getpid().as_raw() as u32;
        let tid = nix::unistd::gettid().as_raw() as u32;

        let path = FdBackedPath::open_for_target(
            Path::new("/proc/thread-self"),
            FdBackedPathFlags::NONE,
            pid,
            tid,
        )
        .unwrap();
        let dest = path.destination().unwrap();
        assert_eq!(dest, Path::new(&format!("/proc/{}/task/{}", pid, tid)));
    }

    #[test]
    fn test_fdbackedpath_resolves_proc_thread_self_for_other_pid() {
        let path = FdBackedPath::open_for_target(
            Path::new("/proc/thread-self"),
            FdBackedPathFlags::NONE,
            1,
            1,
        )
        .unwrap();
        let dest = path.destination().unwrap();
        assert_eq!(dest, Path::new("/proc/1/task/1"));
    }

    #[test]
    fn test_fdbackedpath_resolves_proc_self_for_indirect_link() {
        let tmp = TempDir::new().unwrap();
        let link_path = tmp.path().join("link_to_proc_self");
        symlink("/proc/self", &link_path).unwrap();

        let path =
            FdBackedPath::open_for_target(&link_path, FdBackedPathFlags::NONE, 1, 1).unwrap();
        let dest = path.destination().unwrap();
        assert_eq!(dest, Path::new("/proc/1"));
    }

    #[test]
    fn test_fdbackedpath_resolves_proc_thread_self_for_indirect_link() {
        let tmp = TempDir::new().unwrap();
        let link_path = tmp.path().join("link_to_proc_thread_self");
        symlink("/proc/thread-self", &link_path).unwrap();

        let path =
            FdBackedPath::open_for_target(&link_path, FdBackedPathFlags::NONE, 1, 1).unwrap();
        let dest = path.destination().unwrap();
        assert_eq!(dest, Path::new("/proc/1/task/1"));
    }

    #[test]
    fn test_fdbackedpath_resolves_proc_self_for_relative_link() {
        let tmp = TempDir::new().unwrap();
        let link_path = tmp.path().join("link_to_proc_relative_self");
        symlink("/proc/1/../self", &link_path).unwrap();

        let path =
            FdBackedPath::open_for_target(&link_path, FdBackedPathFlags::NONE, 1, 1).unwrap();
        let dest = path.destination().unwrap();
        assert_eq!(dest, Path::new("/proc/1"));
    }

    #[test]
    fn test_fdbackedpath_resolves_proc_thread_self_for_relative_link() {
        let tmp = TempDir::new().unwrap();
        let link_path = tmp.path().join("link_to_proc_relative_thread_self");
        symlink("/proc/1/../thread-self", &link_path).unwrap();

        let path =
            FdBackedPath::open_for_target(&link_path, FdBackedPathFlags::NONE, 1, 1).unwrap();
        let dest = path.destination().unwrap();
        assert_eq!(dest, Path::new("/proc/1/task/1"));
    }

    #[test]
    fn test_fdbackedpath_resolves_deep_symlink_returns_eloop() {
        let tmp = TempDir::new().unwrap();
        let link_path = tmp.path().join("link_to_itself");
        symlink(&link_path, &link_path).unwrap();

        let res = FdBackedPath::open_for_target(&link_path, FdBackedPathFlags::NONE, 1, 1);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err(), nix::Error::ELOOP);
    }

    #[test]
    fn test_fdbackedpath_resolves_proc_self_fd_unlinked_file() {
        let pid = nix::unistd::getpid().as_raw() as u32;
        let tid = nix::unistd::gettid().as_raw() as u32;

        let tmp = TempDir::new().unwrap();
        let file_path = tmp.path().join("deleted_proc_self_target");
        fs::write(&file_path, b"test payload").unwrap();

        let raw_fd = open(
            &file_path,
            OFlag::O_RDWR | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // Unlink the file while descriptor is open
        fs::remove_file(&file_path).unwrap();

        let proc_fd_path = format!("/proc/self/fd/{}", owned_fd.as_raw_fd());
        let path = FdBackedPath::open_for_target(
            Path::new(&proc_fd_path),
            FdBackedPathFlags::NONE,
            pid,
            tid,
        )
        .unwrap();

        let stat = nix::sys::stat::fstat(path.fd().as_raw_fd()).unwrap();
        assert_eq!(stat.st_nlink, 0);
    }

    #[test]
    fn test_fdbackedpath_resolves_dev_fd_unlinked_file() {
        let pid = nix::unistd::getpid().as_raw() as u32;
        let tid = nix::unistd::gettid().as_raw() as u32;

        let tmp = TempDir::new().unwrap();
        let file_path = tmp.path().join("deleted_dev_fd_target");
        fs::write(&file_path, b"test payload").unwrap();

        let raw_fd = open(
            &file_path,
            OFlag::O_RDWR | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // Unlink the file while descriptor is open
        fs::remove_file(&file_path).unwrap();

        let dev_fd_path = format!("/dev/fd/{}", owned_fd.as_raw_fd());
        let path = FdBackedPath::open_for_target(
            Path::new(&dev_fd_path),
            FdBackedPathFlags::NONE,
            pid,
            tid,
        )
        .unwrap();

        let stat = nix::sys::stat::fstat(path.fd().as_raw_fd()).unwrap();
        assert_eq!(stat.st_nlink, 0);
    }

    #[test]
    fn test_fdbackedpath_resolves_proc_self_fd_pipe() {
        let pid = nix::unistd::getpid().as_raw() as u32;
        let tid = nix::unistd::gettid().as_raw() as u32;

        let (r, _w) = nix::unistd::pipe().unwrap();

        let proc_fd_path = format!("/proc/self/fd/{}", r.as_raw_fd());
        let path = FdBackedPath::open_for_target(
            Path::new(&proc_fd_path),
            FdBackedPathFlags::NONE,
            pid,
            tid,
        )
        .unwrap();

        let stat = nix::sys::stat::fstat(path.fd().as_raw_fd()).unwrap();
        assert!(
            nix::sys::stat::SFlag::from_bits_truncate(stat.st_mode)
                .contains(nix::sys::stat::SFlag::S_IFIFO)
        );
    }

    #[test]
    fn test_fdbackedpath_resolves_dev_fd_pipe() {
        let pid = nix::unistd::getpid().as_raw() as u32;
        let tid = nix::unistd::gettid().as_raw() as u32;

        let (r, _w) = nix::unistd::pipe().unwrap();

        let dev_fd_path = format!("/dev/fd/{}", r.as_raw_fd());
        let path = FdBackedPath::open_for_target(
            Path::new(&dev_fd_path),
            FdBackedPathFlags::NONE,
            pid,
            tid,
        )
        .unwrap();

        let stat = nix::sys::stat::fstat(path.fd().as_raw_fd()).unwrap();
        assert!(
            nix::sys::stat::SFlag::from_bits_truncate(stat.st_mode)
                .contains(nix::sys::stat::SFlag::S_IFIFO)
        );
    }

    #[test]
    fn test_fdbackedpath_pseudo_path_as_directory_returns_enotdir() {
        let pid = nix::unistd::getpid().as_raw() as u32;
        let tid = nix::unistd::gettid().as_raw() as u32;

        // 1. Pipe descriptor followed by a subpath (/proc/self/fd/<pipe>/foo and /dev/fd/<pipe>/foo)
        let (r, _w) = nix::unistd::pipe().unwrap();

        let proc_pipe_subpath = format!("/proc/self/fd/{}/foo", r.as_raw_fd());
        let res1 = FdBackedPath::open_for_target(
            Path::new(&proc_pipe_subpath),
            FdBackedPathFlags::NONE,
            pid,
            tid,
        );
        assert_eq!(res1.unwrap_err(), nix::Error::ENOTDIR);

        let dev_pipe_subpath = format!("/dev/fd/{}/foo", r.as_raw_fd());
        let res2 = FdBackedPath::open_for_target(
            Path::new(&dev_pipe_subpath),
            FdBackedPathFlags::NONE,
            pid,
            tid,
        );
        assert_eq!(res2.unwrap_err(), nix::Error::ENOTDIR);

        // 2. Deleted regular file descriptor followed by a subpath
        let tmp = TempDir::new().unwrap();
        let file_path = tmp.path().join("deleted_file_for_enotdir");
        fs::write(&file_path, b"test").unwrap();

        let raw_fd = open(
            &file_path,
            OFlag::O_RDWR | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        fs::remove_file(&file_path).unwrap();

        let proc_file_subpath = format!("/proc/self/fd/{}/foo", owned_fd.as_raw_fd());
        let res3 = FdBackedPath::open_for_target(
            Path::new(&proc_file_subpath),
            FdBackedPathFlags::NONE,
            pid,
            tid,
        );
        assert_eq!(res3.unwrap_err(), nix::Error::ENOTDIR);

        let dev_file_subpath = format!("/dev/fd/{}/foo", owned_fd.as_raw_fd());
        let res4 = FdBackedPath::open_for_target(
            Path::new(&dev_file_subpath),
            FdBackedPathFlags::NONE,
            pid,
            tid,
        );
        assert_eq!(res4.unwrap_err(), nix::Error::ENOTDIR);
    }
}


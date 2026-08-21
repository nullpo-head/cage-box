/**
 * Copyright 2026 Google LLC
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
use nix::errno::Errno;
use nix::unistd::{close, dup, execv};
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

pub(crate) const BINPRM_BUF_SIZE: usize = 256;
pub(crate) const BINPRM_MAX_RECURSION: usize = 4;

const HELPER_ARGUMENT: &[u8] = b"shebang";
const PAYLOAD_MAGIC: &[u8] = b"\0CAGEBOX-SHEBANG\0";
const MAX_TRAMPOLINE_SIZE: u64 = 64 * 1024;

/// Interpreter path and optional single argument parsed from a Linux shebang.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Shebang {
    pub(crate) interpreter: OsString,
    pub(crate) argument: Option<OsString>,
}

/// Parses a Linux shebang from at most the first `BINPRM_BUF_SIZE` bytes.
///
/// Like the kernel, this accepts a truncated optional argument but rejects a
/// potentially truncated interpreter pathname.
pub(crate) fn parse(header: &[u8]) -> std::result::Result<Option<Shebang>, Errno> {
    let header = &header[..header.len().min(BINPRM_BUF_SIZE)];
    if !header.starts_with(b"#!") {
        return Ok(None);
    }

    let contents = &header[2..];
    let newline = contents.iter().position(|byte| *byte == b'\n');
    let nul = contents.iter().position(|byte| *byte == 0);
    let terminated_at = match (newline, nul) {
        (Some(newline), Some(nul)) => Some(newline.min(nul)),
        (Some(newline), None) => Some(newline),
        (None, Some(nul)) => Some(nul),
        (None, None) if header.len() < BINPRM_BUF_SIZE => Some(contents.len()),
        (None, None) => None,
    };

    let mut line_end = terminated_at.unwrap_or(contents.len());
    while line_end != 0 && is_space_tab(contents[line_end - 1]) {
        line_end -= 1;
    }
    let line = &contents[..line_end];
    let interpreter_start = line
        .iter()
        .position(|byte| !is_space_tab(*byte))
        .ok_or(Errno::ENOEXEC)?;
    let interpreter_end = line[interpreter_start..]
        .iter()
        .position(|byte| is_space_tab(*byte))
        .map(|offset| interpreter_start + offset)
        .unwrap_or(line.len());

    if terminated_at.is_none() && interpreter_end == line.len() {
        return Err(Errno::ENOEXEC);
    }

    let interpreter = OsString::from_vec(line[interpreter_start..interpreter_end].to_vec());
    let argument_start = line[interpreter_end..]
        .iter()
        .position(|byte| !is_space_tab(*byte))
        .map(|offset| interpreter_end + offset);
    let argument = argument_start.map(|start| OsString::from_vec(line[start..].to_vec()));

    Ok(Some(Shebang {
        interpreter,
        argument,
    }))
}

fn is_space_tab(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

/// Validates that `path` can be represented as a Linux shebang interpreter.
pub(crate) fn validate_helper_path(path: &Path) -> Result<()> {
    let bytes = path.as_os_str().as_bytes();
    if bytes
        .iter()
        .any(|byte| matches!(*byte, b' ' | b'\t' | b'\n'))
    {
        bail!(
            "Cage Box executable path cannot be represented in a shebang: {}",
            path.display()
        );
    }
    let line_len = 2 + bytes.len() + 1 + HELPER_ARGUMENT.len() + 1;
    if line_len > BINPRM_BUF_SIZE {
        bail!(
            "Cage Box executable path is too long for a shebang: {}",
            path.display()
        );
    }
    Ok(())
}

/// Builds the unnamed script executed instead of the original shebang file.
pub(crate) fn build_trampoline(
    helper_path: &Path,
    invoked_path: &Path,
    shebang: &Shebang,
) -> Result<Vec<u8>> {
    validate_helper_path(helper_path)?;
    let invoked_path = invoked_path.as_os_str().as_bytes();
    let path_len = u32::try_from(invoked_path.len()).context("invoked path is too long")?;

    let mut bytes = Vec::with_capacity(
        helper_path.as_os_str().as_bytes().len()
            + shebang.interpreter.as_bytes().len()
            + invoked_path.len()
            + 64,
    );
    bytes.extend_from_slice(b"#!");
    bytes.extend_from_slice(helper_path.as_os_str().as_bytes());
    bytes.push(b' ');
    bytes.extend_from_slice(HELPER_ARGUMENT);
    bytes.push(b'\n');
    bytes.extend_from_slice(shebang.interpreter.as_bytes());
    if let Some(argument) = &shebang.argument {
        bytes.push(b' ');
        bytes.extend_from_slice(argument.as_bytes());
    }
    bytes.push(b'\n');
    bytes.extend_from_slice(PAYLOAD_MAGIC);
    bytes.extend_from_slice(&path_len.to_le_bytes());
    bytes.extend_from_slice(invoked_path);
    Ok(bytes)
}

fn decode_trampoline(bytes: &[u8]) -> Result<(PathBuf, Shebang)> {
    let first_newline = bytes
        .iter()
        .position(|byte| *byte == b'\n')
        .context("trampoline has no shebang line")?;
    let second_line_start = first_newline + 1;
    let second_newline = bytes[second_line_start..]
        .iter()
        .position(|byte| *byte == b'\n')
        .map(|offset| second_line_start + offset)
        .context("trampoline has no original interpreter line")?;

    let mut original_header = Vec::with_capacity(second_newline - second_line_start + 3);
    original_header.extend_from_slice(b"#!");
    original_header.extend_from_slice(&bytes[second_line_start..second_newline]);
    original_header.push(b'\n');
    let shebang = parse(&original_header)
        .map_err(|error| anyhow!(error))?
        .context("trampoline contains no original shebang")?;

    let trailer = &bytes[second_newline + 1..];
    let trailer = trailer
        .strip_prefix(PAYLOAD_MAGIC)
        .context("invalid trampoline payload magic")?;
    let length_bytes: [u8; 4] = trailer
        .get(..4)
        .context("truncated trampoline path length")?
        .try_into()
        .expect("four-byte slice must convert to an array");
    let path_len = u32::from_le_bytes(length_bytes) as usize;
    let path = trailer
        .get(4..)
        .filter(|path| path.len() == path_len)
        .context("invalid trampoline path length")?;
    Ok((PathBuf::from(OsString::from_vec(path.to_vec())), shebang))
}

/// Runs the hidden userspace shebang expander. Successful execution does not
/// return; recursion discovered after monitor preflight exits with status 126.
pub(crate) fn run_helper(args: Vec<OsString>) -> Result<()> {
    let (script_fd_path, original_args) = args
        .split_first()
        .context("missing trampoline script descriptor")?;
    let target_fd = parse_script_fd(script_fd_path)?;
    let decoded = read_payload_from_target_fd(target_fd)?;
    let (original_path, first_shebang) = decoded;

    let mut current = first_shebang.interpreter;
    let mut tail = Vec::new();
    if let Some(argument) = first_shebang.argument {
        tail.push(argument);
    }
    tail.push(original_path.into_os_string());
    tail.extend(original_args.iter().cloned());

    let mut expansions = 1;
    loop {
        let mut file = File::open(&current)
            .with_context(|| format!("failed to open interpreter {:?}", current))?;
        let mut header = [0u8; BINPRM_BUF_SIZE];
        let bytes_read = file
            .read(&mut header)
            .with_context(|| format!("failed to read interpreter {:?}", current))?;
        let Some(next) = parse(&header[..bytes_read]).map_err(|error| anyhow!(error))? else {
            break;
        };
        if expansions == BINPRM_MAX_RECURSION {
            eprintln!("Cage Box: shebang recursion limit exceeded");
            std::process::exit(126);
        }
        expansions += 1;

        let mut next_tail = Vec::with_capacity(tail.len() + 2);
        if let Some(argument) = next.argument {
            next_tail.push(argument);
        }
        next_tail.push(current);
        next_tail.extend(tail);
        tail = next_tail;
        current = next.interpreter;
    }

    let program = executable_path(&current);
    let program = CString::new(program.as_os_str().as_bytes())
        .context("interpreter path contains a null byte")?;
    let arguments = std::iter::once(current.clone())
        .chain(tail)
        .map(|argument| {
            CString::new(argument.as_bytes()).context("interpreter argument contains a null byte")
        })
        .collect::<Result<Vec<_>>>()?;
    execv(&program, &arguments)
        .map(|never| match never {})
        .with_context(|| format!("failed to execute interpreter {:?}", current))
}

fn executable_path(path: &OsStr) -> PathBuf {
    let path = Path::new(path);
    if path.is_absolute() || path.components().count() > 1 {
        path.to_path_buf()
    } else {
        Path::new(".").join(path)
    }
}

fn parse_script_fd(path: &OsStr) -> Result<RawFd> {
    let bytes = path.as_bytes();
    let number = bytes
        .strip_prefix(b"/dev/fd/")
        .or_else(|| bytes.strip_prefix(b"/proc/self/fd/"))
        .context("unexpected trampoline script descriptor path")?;
    let number = std::str::from_utf8(number)
        .context("trampoline descriptor is not decimal")?
        .parse::<RawFd>()
        .context("invalid trampoline descriptor")?;
    if number < 0 {
        bail!("invalid negative trampoline descriptor");
    }
    Ok(number)
}

fn read_payload_from_target_fd(target_fd: RawFd) -> Result<(PathBuf, Shebang)> {
    let duplicate = dup(target_fd).context("failed to duplicate trampoline descriptor")?;
    close(target_fd).context("failed to close inherited trampoline descriptor")?;
    // SAFETY: dup returned a fresh descriptor owned by this process.
    let duplicate = unsafe { OwnedFd::from_raw_fd(duplicate) };
    let mut file = File::from(duplicate);
    file.seek(SeekFrom::Start(0))
        .context("failed to rewind trampoline descriptor")?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(MAX_TRAMPOLINE_SIZE + 1)
        .read_to_end(&mut bytes)
        .context("failed to read trampoline payload")?;
    if bytes.len() as u64 > MAX_TRAMPOLINE_SIZE {
        bail!("trampoline payload is too large");
    }
    decode_trampoline(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(header: &[u8]) -> Shebang {
        parse(header).unwrap().unwrap()
    }

    #[test]
    fn non_script_is_not_claimed() {
        assert_eq!(parse(b"ELF").unwrap(), None);
    }

    #[test]
    fn parses_leading_whitespace_and_single_optional_argument() {
        assert_eq!(
            parsed(b"#! \t/usr/bin/env  -S python -u \t\nignored"),
            Shebang {
                interpreter: OsString::from("/usr/bin/env"),
                argument: Some(OsString::from("-S python -u")),
            }
        );
    }

    #[test]
    fn rejects_missing_or_truncated_interpreter() {
        assert_eq!(parse(b"#! \t\n"), Err(Errno::ENOEXEC));
        let mut truncated = vec![b'x'; BINPRM_BUF_SIZE];
        truncated[..2].copy_from_slice(b"#!");
        assert_eq!(parse(&truncated), Err(Errno::ENOEXEC));
    }

    #[test]
    fn accepts_truncated_optional_argument() {
        let mut header = b"#!/bin/interpreter argument".to_vec();
        header.resize(BINPRM_BUF_SIZE, b'x');
        let parsed = parsed(&header);
        assert_eq!(parsed.interpreter, "/bin/interpreter");
        assert!(parsed.argument.unwrap().as_bytes().ends_with(b"xxx"));
    }

    #[test]
    fn nul_terminates_shebang() {
        assert_eq!(
            parsed(b"#!/bin/sh arg\0ignored"),
            Shebang {
                interpreter: OsString::from("/bin/sh"),
                argument: Some(OsString::from("arg")),
            }
        );
    }

    #[test]
    fn trampoline_round_trip_preserves_non_utf8_path() {
        let shebang = Shebang {
            interpreter: OsString::from("/bin/interpreter"),
            argument: Some(OsString::from("one argument")),
        };
        let invoked = PathBuf::from(OsString::from_vec(b"relative/na\xffme\n".to_vec()));
        let bytes = build_trampoline(Path::new("/usr/bin/cage-box"), &invoked, &shebang).unwrap();
        assert_eq!(decode_trampoline(&bytes).unwrap(), (invoked, shebang));
    }

    #[test]
    fn trampoline_decoder_rejects_truncated_path() {
        let shebang = Shebang {
            interpreter: OsString::from("/bin/sh"),
            argument: None,
        };
        let mut bytes = build_trampoline(
            Path::new("/usr/bin/cage-box"),
            Path::new("script"),
            &shebang,
        )
        .unwrap();
        bytes.pop();
        assert!(decode_trampoline(&bytes).is_err());
    }

    #[test]
    fn helper_path_rejects_whitespace_and_excessive_length() {
        assert!(validate_helper_path(Path::new("/tmp/cage box")).is_err());
        let long = PathBuf::from(format!("/{}", "x".repeat(BINPRM_BUF_SIZE)));
        assert!(validate_helper_path(&long).is_err());
    }

    #[test]
    fn bare_relative_interpreter_does_not_use_path_search() {
        assert_eq!(
            executable_path(OsStr::new("interpreter")),
            Path::new("./interpreter")
        );
        assert_eq!(
            executable_path(OsStr::new("dir/interpreter")),
            Path::new("dir/interpreter")
        );
    }
}

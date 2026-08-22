# Cage Box: a Seccomp-Brokered Sandbox

> [!WARNING]
> Cage Box is experimental software. It is currently under active development and is not a production-ready, security-audited sandbox.
> Do not use it as the sole security boundary to protect critical data or production environments.

Cage Box is a rootless, standalone sandbox on Linux that executes commands with granular file access permissions. By combining Landlock, seccomp notify, and ptrace, it supports both static allow rules and runtime interactive allow/deny decisions.

## Vision and What Cage Box Can Do

Software should be able to declare the file access permissions it requires—which files it can read, write, or execute—in an inspectable and verifiable manner.
Cage Box envisions a world where scripts and binaries declare minimal required file permissions, allowing users to review and verify those permissions before execution.
Additionally, when running untrusted software without such declarations, Cage Box provides a way to interactively approve or deny access to resources on the fly.

Cage Box is not intended to replace system-wide security policies like AppArmor or SELinux.
Instead, it is a standalone tool designed to contain arbitrary commands on demand.
It operates entirely within standard unprivileged user permissions, without requiring root privileges or user namespaces.

With the current implementation, you can:

- Allow read, write, and execute permissions on a per-path basis via the command line or rule files.
- Interactively allow or deny requested paths on the fly in interactive mode.
- Export permission rules added during an interactive session to a file for reuse in subsequent runs.

## How It Works: Seccomp-Brokered Sandbox

Cage Box is built on an architecture we call the **Seccomp Broker**.
A Seccomp-Brokered Sandbox is a novel approach combining seccomp notify and Landlock.

| Mechanism | Role |
| --- | --- |
| Landlock LSM | Translates allow rules into kernel-level file access restrictions and applies them to the target process and its descendants. |
| seccomp-BPF + seccomp notify | Traps file-related system calls and delegates handling to the monitor process. |
| Monitor process | Inspects file paths and requested permissions intercepted by seccomp notify. Emulates file operations as needed and injects the resulting file descriptors back into the target process within the Landlock domain. |

In standard mode, Landlock and the monitor enforce explicitly configured rules.
In interactive mode, Cage Box first restricts all file access of the target process using Landlock, then prompts the user whenever a file access request is trapped via seccomp notify. For approved `open`-family system calls, the monitor injects the file descriptor it opened into the target process via seccomp notify.
The seccomp monitor process acts as a broker for all file access.

## Usage

The basic syntax is as follows:

```console
$ cage-box [CAGE_BOX_OPTIONS] -- COMMAND [ARGUMENTS...]
```

### Running with Static Allow Rules

The following example allows `cat` and its shared libraries to be read and executed, while only allowing read access to `/etc/hostname`:

```console
$ cage-box \
    --allow-path %system_bins@rx \
    --allow-path %system_libs@r \
    --allow-path /etc/hostname@r \
    -- /bin/cat /etc/hostname
```

Access to paths that are not permitted typically fails with `EPERM` (`Operation not permitted`).
Rules applied to a directory also apply recursively to all its contents.

`--allow-path` (short form `-p`) can be specified multiple times:

```text
--allow-path PATH@PERMISSIONS
```

Permissions are specified by combining the following characters:

| Character | Meaning |
| --- | --- |
| `r` | Read |
| `w` | Write, create, delete, etc. |
| `x` | Execute |

If the permissions part is omitted, it defaults to `rwx`. To avoid granting unintended permissions, you should typically specify only the characters you need.

The following built-in constants can be used at the beginning of a path:

| Constant | Expands to |
| --- | --- |
| `%home` | The directory indicated by the `HOME` environment variable |
| `%system_bins` | `/bin`, `/usr/bin`, `/usr/local/bin` |
| `%system_libs` | `/lib`, `/usr/lib`, `/usr/local/lib` |

`~` can also be used to represent the home directory. Paths are normalized at startup, and paths containing `..` are rejected.

### Using Rule Files

In a rule file, specify `allow PERMISSIONS PATH` on each line.
Blank lines and comments starting with `#` are supported.

```text
# sandbox.cbx
allow rx %system_bins
allow r  %system_libs
allow r  "/etc/ssl"
allow rw "/tmp/my-workspace"
```

Load the rule file as follows:

```console
$ cage-box --rule-file sandbox.cbx -- /bin/bash
```

The short form for `--rule-file` is `-r`. When specified alongside `--allow-path` on the command line, rules from both sources are combined.

Currently, target paths in rules must exist at startup.
If you need to create a new file, grant `w` permission to its parent directory.

### Interactive Mode

Commands for which you cannot write all rules in advance can be run with `--interactive` or `-i`:

```console
$ cage-box \
    --interactive \
    --allow-path %system_bins@rx \
    --allow-path %system_libs@r \
    --output-rule-file learned.cbx \
    -- python3 script.py
```

When an unpermitted path access occurs, Cage Box displays the target path and requested permissions, prompting you to allow or deny it.

The target program runs inside a dedicated pseudo-terminal (PTY), and its output is sanitized before being forwarded to the actual terminal.
The Cage Box prompt displays a per-session badge to reduce the risk of the target program spoofing Cage Box permission prompts.

Specifying `--output-rule-file` (short form `-o`) saves the initial rules along with any rules added during the interactive session to a file. After reviewing the contents, you can reuse them in future runs using `--rule-file`.

## Current Status and Security Considerations

- Linux-only: requires Landlock, seccomp user notification (seccomp notify), and ptrace.
- The primary restriction target is the filesystem. Network sandboxing is theoretically possible, but not yet implemented.
- Monitored and emulated system calls are not yet exhaustive; unsupported system calls and Linux features remain.
    - In particular, interactive mode does not currently support `openat2` and `execveat`. Please report your use cases if you need them.
- Emulation via seccomp notify and rewriting `execve` via ptrace are complex, with corner cases where behavior may not completely match standard Linux system calls.

Cage Box itself does not require root privileges. You should normally run it without `sudo`.

## Installation and Building

### Requirements

In containerized or restricted CI environments, seccomp or ptrace usage may be denied by outer security policies even if the kernel supports them.

On Debian or Ubuntu-based systems, you can install the main non-Rust dependencies with:

```console
$ sudo apt-get update
$ sudo apt-get install build-essential pkg-config libseccomp-dev
```

### Building

Run from the root of the repository:

```console
$ cargo build --release
```

The compiled binary will be placed at `target/release/cage-box`. For example, to install it for the current user:

```console
$ install -Dm755 target/release/cage-box "$HOME/.local/bin/cage-box"
```

Make sure `$HOME/.local/bin` is in your `PATH`.

### Testing

```console
$ cargo test
```

Some integration tests use Landlock, seccomp notify, and ptrace.
If tests fail, first verify your host kernel support and outer sandbox policies.

## Contributing

Contributions are welcome. Please refer to [`CONTRIBUTING.md`](CONTRIBUTING.md) for CLA, community guidelines, and code review procedures.

## License

Apache License 2.0. See [`LICENSE`](LICENSE) for details.

## Disclaimer

This project is not an official Google project. It is not supported by Google and Google specifically disclaims all warranties as to its quality, merchantability, or fitness for a particular purpose.

This project is not an officially supported Google product. This project is not eligible for the [Google Open Source Software Vulnerability Rewards Program](https://bughunters.google.com/open-source-security).

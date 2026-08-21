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

// Replaces itself by PATH-searching for a bare program name. The inherited
// $PATH lists a nonexistent directory first, so the first execve candidate must
// return ENOENT (not EPERM) for the userspace PATH walk to keep going and find
// the real binary. Only reaches the eprintln/exit if every candidate failed.
use std::os::unix::process::CommandExt;

fn main() {
    let err = std::process::Command::new("true").exec();
    eprintln!("PATH-searched exec failed: {err}");
    std::process::exit(3);
}

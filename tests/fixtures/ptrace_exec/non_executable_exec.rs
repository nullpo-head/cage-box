use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;

unsafe extern "C" {
    fn execve(path: *const i8, argv: *const *const i8, envp: *const *const i8) -> i32;
    fn fcntl(fd: i32, command: i32, ...) -> i32;
}

fn open_fds() -> Vec<i32> {
    const F_GETFD: i32 = 1;
    (3..128)
        .filter(|fd| {
            // SAFETY: F_GETFD takes no variadic argument and accepts any
            // integer descriptor, reporting EBADF when it is closed.
            (unsafe { fcntl(*fd, F_GETFD) }) != -1
        })
        .collect()
}

fn main() {
    const EACCES: i32 = 13;
    let path = CString::new(
        std::env::args_os()
            .nth(1)
            .expect("missing target path")
            .as_bytes(),
    )
    .unwrap();
    let arg0 = CString::new("non-executable").unwrap();
    let argv = [arg0.as_ptr(), std::ptr::null()];
    let envp = [std::ptr::null::<i8>()];
    let before = open_fds();
    // SAFETY: path and both null-terminated pointer arrays remain alive for
    // the duration of execve.
    unsafe {
        execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
    }
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap();
    let fds_unchanged = open_fds() == before;
    eprintln!("non-executable exec errno={errno}, fds unchanged={fds_unchanged}");
    if errno != EACCES || !fds_unchanged {
        std::process::exit(111);
    }
}

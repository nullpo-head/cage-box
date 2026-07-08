use std::ffi::CString;

unsafe extern "C" {
    fn syscall(num: isize, ...) -> isize;
}

fn main() {
    const SYS_EXECVEAT: isize = 322;
    const AT_FDCWD: isize = -100;

    let path = CString::new("/bin/true").unwrap();
    let arg0 = CString::new("true").unwrap();
    let argv = [arg0.as_ptr(), std::ptr::null()];
    let envp = [std::ptr::null::<i8>()];

    // SAFETY: the arguments follow the x86_64 execveat syscall ABI, and path
    // and both null-terminated pointer arrays remain alive for the call.
    let ret = unsafe {
        syscall(
            SYS_EXECVEAT,
            AT_FDCWD,
            path.as_ptr(),
            argv.as_ptr(),
            envp.as_ptr(),
            0isize,
        )
    };
    eprintln!(
        "execveat failed: ret={ret} err={}",
        std::io::Error::last_os_error()
    );
    std::process::exit(111);
}

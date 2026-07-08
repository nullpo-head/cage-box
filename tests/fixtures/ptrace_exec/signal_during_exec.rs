use std::ffi::CString;

unsafe extern "C" {
    fn execve(path: *const i8, argv: *const *const i8, envp: *const *const i8) -> i32;
    fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
    fn ualarm(usec: u32, interval: u32) -> u32;
    fn write(fd: i32, buf: *const u8, count: usize) -> isize;
}

extern "C" fn handle_signal(_sig: i32) {
    static MESSAGE: &[u8] = b"signal-during-exec\n";
    // SAFETY: write accepts any integer descriptor, and MESSAGE is readable
    // for the supplied length.
    unsafe {
        write(2, MESSAGE.as_ptr(), MESSAGE.len());
    }
}

fn main() {
    const SIGALRM: i32 = 14;

    // SAFETY: the signal handler has the required ABI, the alarm duration is
    // finite, and the execve strings and pointer arrays remain alive for the
    // duration of the call.
    unsafe {
        signal(SIGALRM, handle_signal);
        ualarm(200_000, 0);

        let path = CString::new("/bin/true").unwrap();
        let arg0 = CString::new("true").unwrap();
        let argv = [arg0.as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null::<i8>()];
        execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
    }

    eprintln!("exec failed: {}", std::io::Error::last_os_error());
    std::process::exit(111);
}

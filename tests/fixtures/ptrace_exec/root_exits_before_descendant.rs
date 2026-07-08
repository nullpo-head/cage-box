unsafe extern "C" {
    fn fork() -> i32;
    fn usleep(usec: u32) -> i32;
    fn write(fd: i32, buf: *const u8, count: usize) -> isize;
    fn _exit(status: i32) -> !;
}

fn main() {
    let marker_fd = std::env::args()
        .nth(1)
        .expect("missing marker fd")
        .parse::<i32>()
        .expect("invalid marker fd");
    // SAFETY: fork takes no arguments and duplicates this single-threaded process.
    let pid = unsafe { fork() };
    if pid < 0 {
        std::process::exit(111);
    }
    if pid == 0 {
        static MARKER: &[u8] = b"done";
        // SAFETY: usleep accepts this finite duration; marker_fd is inherited,
        // MARKER is valid for its length, and _exit does not return.
        unsafe {
            usleep(300_000);
            if write(marker_fd, MARKER.as_ptr(), MARKER.len()) != MARKER.len() as isize {
                _exit(112);
            }
            _exit(0);
        }
    }
    // SAFETY: _exit terminates the parent without returning.
    unsafe { _exit(7) }
}

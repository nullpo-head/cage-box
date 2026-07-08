use std::ffi::CString;
use std::sync::{Arc, Barrier, mpsc};
use std::thread;

unsafe extern "C" {
    fn execve(path: *const i8, argv: *const *const i8, envp: *const *const i8) -> i32;
}

fn main() {
    const EPERM: i32 = 1;
    const EBUSY: i32 = 16;
    for attempt in 1..=32 {
        let barrier = Arc::new(Barrier::new(3));
        let (tx, rx) = mpsc::channel();
        let mut threads = Vec::new();
        for _ in 0..2 {
            let barrier = barrier.clone();
            let tx = tx.clone();
            threads.push(thread::spawn(move || {
                let path = CString::new("/bin/true").unwrap();
                let arg0 = CString::new("true").unwrap();
                let argv = [arg0.as_ptr(), std::ptr::null()];
                let envp = [std::ptr::null::<i8>()];
                barrier.wait();
                // SAFETY: the C strings and null-terminated pointer arrays
                // remain alive for the duration of execve.
                unsafe {
                    execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
                }
                tx.send(std::io::Error::last_os_error().raw_os_error().unwrap())
                    .unwrap();
            }));
        }
        barrier.wait();
        drop(tx);

        let mut errors = rx.iter().collect::<Vec<_>>();
        errors.sort_unstable();
        for thread in threads {
            thread.join().unwrap();
        }
        if errors == [EPERM, EBUSY] {
            eprintln!("concurrent exec errors: {errors:?}, attempt={attempt}");
            return;
        }
        if errors != [EPERM, EPERM] {
            eprintln!("unexpected concurrent exec errors: {errors:?}");
            std::process::exit(111);
        }
    }
    eprintln!("concurrent exec did not exercise EBUSY");
    std::process::exit(111);
}

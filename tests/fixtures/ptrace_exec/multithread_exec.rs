use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

fn main() {
    let barrier = Arc::new(Barrier::new(2));
    let sibling_barrier = barrier.clone();
    let _exec_thread = thread::spawn(move || {
        sibling_barrier.wait();
        let err = Command::new("/bin/true").exec();
        eprintln!("exec failed: {err}");
        std::process::exit(111);
    });

    barrier.wait();
    loop {
        thread::sleep(Duration::from_millis(20));
    }
}

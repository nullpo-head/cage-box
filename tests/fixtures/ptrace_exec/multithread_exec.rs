use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

fn main() {
    let target = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/bin/true".to_string());
    let barrier = Arc::new(Barrier::new(2));
    let sibling_barrier = barrier.clone();
    let _exec_thread = thread::spawn(move || {
        sibling_barrier.wait();
        let err = Command::new(target).exec();
        eprintln!("exec failed: {err}");
        std::process::exit(111);
    });

    barrier.wait();
    loop {
        thread::sleep(Duration::from_millis(20));
    }
}

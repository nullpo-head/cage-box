use std::arch::asm;
use std::ffi::CString;

fn main() {
    const EFAULT: i32 = 14;
    const SYS_EXECVE: u64 = 59;

    let path = CString::new("/bin/true").unwrap();
    let envp = [std::ptr::null::<i8>()];
    let original_path = path.as_ptr() as u64;
    let original_argv = 1u64;
    let original_envp = envp.as_ptr() as u64;
    let exec_result: u64;
    let returned_path: u64;
    let returned_argv: u64;
    let returned_envp: u64;
    // SAFETY: this follows the x86_64 syscall ABI and declares the registers
    // clobbered by `syscall`. The invalid argv is intentional and makes execve
    // return EFAULT after Cage Box injects the executable descriptor.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") SYS_EXECVE => exec_result,
            inlateout("rdi") original_path => returned_path,
            inlateout("rsi") original_argv => returned_argv,
            inlateout("rdx") original_envp => returned_envp,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    let exec_errno = -(exec_result as i64) as i32;
    let registers_restored = (returned_path, returned_argv, returned_envp)
        == (original_path, original_argv, original_envp);
    eprintln!("failed exec errno={exec_errno}, registers restored={registers_restored}");
    if exec_errno != EFAULT || !registers_restored {
        std::process::exit(111);
    }
}

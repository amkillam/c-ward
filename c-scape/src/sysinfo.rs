use libc::{c_int, c_long};

use crate::syscall_ret::syscall_ret_int;

#[no_mangle]
unsafe extern "C" fn sysinfo(info: *mut libc::sysinfo) -> c_int {
    libc!(libc::sysinfo(info));

    let r = syscalls::raw_syscall!(libc::SYS_sysinfo, info) as c_int;
    syscall_ret_int(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use errno::errno;

    #[test]
    fn test_sysinfo() {
        unsafe {
            let mut info: libc::sysinfo = core::mem::zeroed();
            let ret = sysinfo(&mut info as *mut libc::sysinfo);
            assert_eq!(ret, 0, "sysinfo failed with errno {}", errno());

            // Check that basic fields populated by sysinfo are non-zero/valid
            assert!(info.uptime >= 0, "uptime is negative: {}", info.uptime);
            assert!(
                info.totalram > 0,
                "totalram is zero or negative: {}",
                info.totalram
            );
        }
    }
}

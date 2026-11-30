use libc::{c_char, c_int, c_long, c_longlong};

use crate::syscall_ret::syscall_ret_int;

const TIME_T_WIDTH_GT_LONG: bool =
    core::mem::size_of::<libc::time_t>() > core::mem::size_of::<c_long>();

#[cfg_attr(target_os = "netbsd", export_name = "__getrusage50")]
#[cfg_attr(gnu_time_bits64, export_name = "__getrusage64")]
#[cfg_attr(musl_redir_time64, export_name = "__getrusage_time64")]
#[no_mangle]
unsafe extern "C" fn getrusage(who: c_int, ru: *mut libc::rusage) -> c_int {
    libc!(libc::getrusage(who, ru));

    #[cfg(target_pointer_width = "64")]
    {
        let mut kru64: [c_longlong; 18] = [0; 18];
        let r = syscalls::raw_syscall!(libc::SYS_getrusage, who, kru64.as_mut_ptr()) as c_int;
        if r == 0 {
            (*ru).ru_utime = libc::timeval {
                tv_sec: kru64[0] as libc::time_t,
                tv_usec: kru64[1] as libc::suseconds_t,
            };
            (*ru).ru_stime = libc::timeval {
                tv_sec: kru64[2] as libc::time_t,
                tv_usec: kru64[3] as libc::suseconds_t,
            };
            let slots = ru as *mut c_char;
            for i in 0..14 {
                let slot_ptr = slots.add(
                    core::mem::size_of::<libc::timeval>() * 2 + i * core::mem::size_of::<c_long>(),
                );
                *(slot_ptr as *mut c_long) = kru64[4 + i] as c_long;
            }
        }
        if r != -libc::ENOSYS {
            return syscall_ret_int(r);
        }
    }

    let dest = (ru as *mut c_char).add(core::mem::size_of::<libc::timeval>() * 2) as *mut c_long;
    let r = syscalls::raw_syscall!(libc::SYS_getrusage, who, dest) as c_int;
    // TODO: This could/should really be a conditional compilation block.
    // However, the specific target triples which lead to 32-bit time_t on a 64-bit architecture are
    // not well-documented, and are likely to change as further targets are added to Rust, Linux, and
    // Rust's libc by extension.
    if TIME_T_WIDTH_GT_LONG && r == 0 {
        let mut kru: [c_long; 4] = [0; 4];
        core::ptr::copy_nonoverlapping(dest, kru.as_mut_ptr(), 4);
        (*ru).ru_utime = libc::timeval {
            tv_sec: kru[0] as libc::time_t,
            tv_usec: kru[1] as libc::suseconds_t,
        };
        (*ru).ru_stime = libc::timeval {
            tv_sec: kru[2] as libc::time_t,
            tv_usec: kru[3] as libc::suseconds_t,
        };
    }
    syscall_ret_int(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use errno::errno;

    #[test]
    fn test_getrusage() {
        unsafe {
            let mut usage: libc::rusage = core::mem::zeroed();
            let ret = getrusage(libc::RUSAGE_SELF, &mut usage as *mut libc::rusage);
            assert_eq!(ret, 0, "getrusage failed with errno {}", errno());
            // We can't really assert much about the contents of `usage`, but at
            // least check that some fields are non-zero.
            assert!(
                usage.ru_utime.tv_sec >= 0,
                "ru_utime.tv_sec is negative: {}",
                usage.ru_utime.tv_sec
            );
            assert!(
                usage.ru_stime.tv_sec >= 0,
                "ru_stime.tv_sec is negative: {}",
                usage.ru_stime.tv_sec
            );
        }
    }
}

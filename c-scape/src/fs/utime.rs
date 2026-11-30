use core::ffi::CStr;
use core::ptr;
use rustix::fd::BorrowedFd;
use rustix::fs::{AtFlags, Timestamps, UTIME_NOW};
use rustix::time::Timespec;

use libc::{c_char, c_int};

use crate::convert_res;
use errno::{set_errno, Errno};

unsafe fn timestamp_from_timespecs(times: *const [libc::timespec; 2]) -> Timestamps {
    let mut timestamps = Timestamps {
        last_access: Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_NOW,
        },
        last_modification: Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_NOW,
        },
    };

    if !times.is_null() {
        #[allow(clippy::useless_conversion)]
        {
            timestamps.last_access.tv_sec = (*times)[0].tv_sec.into();
            timestamps.last_access.tv_nsec = (*times)[0].tv_nsec.into();
            timestamps.last_modification.tv_sec = (*times)[1].tv_sec.into();
            timestamps.last_modification.tv_nsec = (*times)[1].tv_nsec.into();
        }
    }

    timestamps
}

#[cfg_attr(gnu_time_bits64, export_name = "__futimens64")]
#[cfg_attr(musl_redir_time64, export_name = "__futimens_time64")]
#[cfg(not(target_os = "l4re"))]
#[no_mangle]
unsafe extern "C" fn futimens(fd: c_int, times: *const libc::timespec) -> c_int {
    libc!(libc::futimens(fd, times));

    if fd == -1 {
        set_errno(Errno(libc::EBADF));
        return -1;
    }

    let times = times.cast::<[libc::timespec; 2]>();

    match convert_res(rustix::fs::futimens(
        BorrowedFd::borrow_raw(fd),
        &timestamp_from_timespecs(times),
    )) {
        Some(_) => 0,
        None => -1,
    }
}

#[cfg_attr(gnu_time_bits64, export_name = "__utimensat64")]
#[cfg_attr(musl_redir_time64, export_name = "__utimensat_time64")]
#[no_mangle]
unsafe extern "C" fn utimensat(
    fd: c_int,
    path: *const c_char,
    times: *const libc::timespec,
    flags: c_int,
) -> c_int {
    libc!(libc::utimensat(fd, path, times, flags));

    let times = times.cast::<[libc::timespec; 2]>();
    let flags = AtFlags::from_bits(flags as _).unwrap();

    match convert_res(rustix::fs::utimensat(
        BorrowedFd::borrow_raw(fd),
        CStr::from_ptr(path),
        &timestamp_from_timespecs(times),
        flags,
    )) {
        Some(()) => 0,
        None => -1,
    }
}

#[cfg_attr(target_os = "netbsd", export_name = "__utimes50")]
#[cfg_attr(gnu_time_bits64, export_name = "__utimes64")]
#[cfg_attr(musl_redir_time64, export_name = "__utimes_time64")]
#[no_mangle]
unsafe extern "C" fn utimes(path: *const c_char, times: *const libc::timeval) -> c_int {
    libc!(libc::utimes(path, times));

    let mut arr: [libc::timespec; 2] = core::mem::zeroed();

    let times = times.cast::<[libc::timeval; 2]>();
    if !times.is_null() {
        for (i, item) in arr.iter_mut().enumerate() {
            item.tv_sec = (*times)[i].tv_sec;

            match (*times)[i].tv_usec.checked_mul(1000) {
                Some(t) => item.tv_nsec = t as _,
                None => {
                    set_errno(Errno(libc::EINVAL));
                    return -1;
                }
            }
        }
    }

    utimensat(
        libc::AT_FDCWD,
        path,
        if times.is_null() {
            ptr::null()
        } else {
            arr.as_ptr()
        },
        0,
    )
}

#[cfg_attr(gnu_time_bits64, export_name = "__lutimes64")]
#[cfg_attr(musl_redir_time64, export_name = "__lutimes_time64")]
#[cfg_attr(target_os = "netbsd", export_name = "__lutimes50")]
#[no_mangle]
unsafe extern "C" fn lutimes(path: *const c_char, times: *const libc::timeval) -> c_int {
    libc!(libc::lutimes(path, times));

    let mut arr: [libc::timespec; 2] = core::mem::zeroed();

    let times = times.cast::<[libc::timeval; 2]>();
    if !times.is_null() {
        for (i, item) in arr.iter_mut().enumerate() {
            item.tv_sec = (*times)[i].tv_sec;

            match (*times)[i].tv_usec.checked_mul(1000) {
                Some(t) => item.tv_nsec = t as _,
                None => {
                    set_errno(Errno(libc::EINVAL));
                    return -1;
                }
            }
        }
    }

    utimensat(
        libc::AT_FDCWD,
        path,
        if times.is_null() {
            ptr::null()
        } else {
            arr.as_ptr()
        },
        libc::AT_SYMLINK_NOFOLLOW,
    )
}

#[cfg_attr(gnu_time_bits64, export_name = "__futimes64")]
#[cfg_attr(musl_redir_time64, export_name = "__futimes_time64")]
#[cfg_attr(target_os = "netbsd", export_name = "__futimes50")]
#[no_mangle]
unsafe extern "C" fn futimes(fd: c_int, times: *const libc::timeval) -> c_int {
    libc!(libc::futimes(fd, times));

    let mut arr: [libc::timespec; 2] = core::mem::zeroed();

    let times = times.cast::<[libc::timeval; 2]>();
    if !times.is_null() {
        for (i, item) in arr.iter_mut().enumerate() {
            item.tv_sec = (*times)[i].tv_sec;

            match (*times)[i].tv_usec.checked_mul(1000) {
                Some(t) => item.tv_nsec = t as _,
                None => {
                    set_errno(Errno(libc::EINVAL));
                    return -1;
                }
            }
        }
    }

    futimens(
        fd,
        if times.is_null() {
            ptr::null()
        } else {
            arr.as_ptr()
        },
    )
}

#[cfg_attr(target_os = "netbsd", export_name = "__utime50")]
#[cfg_attr(any(gnu_time_bits64, musl_redir_time64), export_name = "__utime64")]
#[no_mangle]
unsafe extern "C" fn utime(filename: *const c_char, buf: *const libc::utimbuf) -> c_int {
    libc!(libc::utime(filename, buf));

    if buf.is_null() {
        utimes(filename, ptr::null())
    } else {
        let buf = &*buf;

        let tvp = [
            libc::timeval {
                tv_sec: buf.actime,
                tv_usec: 0,
            },
            libc::timeval {
                tv_sec: buf.modtime,
                tv_usec: 0,
            },
        ];

        utimes(filename, tvp.as_ptr())
    }
}

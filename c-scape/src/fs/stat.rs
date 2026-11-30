use core::ffi::CStr;
use core::mem::size_of_val;
use core::ptr::{addr_of, addr_of_mut, copy_nonoverlapping};
use errno::{set_errno, Errno};
use libc::{c_char, c_int};
use rustix::fd::BorrowedFd;
use rustix::fs::AtFlags;

use crate::convert_res;

fn rustix_stat_to_libc_stat(
    rustix_stat: rustix::fs::Stat,
) -> Result<libc::stat, core::num::TryFromIntError> {
    // SAFETY: libc structs can be zero-initialized freely
    let mut stat: libc::stat = unsafe { core::mem::zeroed() };
    #[allow(clippy::useless_conversion)]
    {
        stat.st_dev = rustix_stat.st_dev.try_into()?;
        stat.st_ino = rustix_stat.st_ino.try_into()?;
        stat.st_nlink = rustix_stat.st_nlink.try_into()?;
        stat.st_mode = rustix_stat.st_mode.try_into()?;
        stat.st_uid = rustix_stat.st_uid.try_into()?;
        stat.st_gid = rustix_stat.st_gid.try_into()?;
        stat.st_rdev = rustix_stat.st_rdev.try_into()?;
        stat.st_size = rustix_stat.st_size.try_into()?;
        stat.st_blksize = rustix_stat.st_blksize.try_into()?;
        stat.st_blocks = rustix_stat.st_blocks.try_into()?;
        stat.st_atime = rustix_stat.st_atime.try_into()?;
        stat.st_atime_nsec = rustix_stat.st_atime_nsec.try_into()?;
        stat.st_mtime = rustix_stat.st_mtime.try_into()?;
        stat.st_mtime_nsec = rustix_stat.st_mtime_nsec.try_into()?;
        stat.st_ctime = rustix_stat.st_ctime as crate::time_t;
        stat.st_ctime_nsec = rustix_stat.st_ctime_nsec.try_into()?;
    }
    Ok(stat)
}

fn rustix_stat_to_libc_stat64(
    rustix_stat: rustix::fs::Stat,
) -> Result<libc::stat64, core::num::TryFromIntError> {
    // SAFETY: libc structs can be zero-initialized freely
    let mut stat: libc::stat64 = unsafe { core::mem::zeroed() };
    #[allow(clippy::useless_conversion)]
    {
        stat.st_dev = rustix_stat.st_dev.try_into()?;
        stat.st_ino = rustix_stat.st_ino.try_into()?;
        stat.st_nlink = rustix_stat.st_nlink.try_into()?;
        stat.st_mode = rustix_stat.st_mode.try_into()?;
        stat.st_uid = rustix_stat.st_uid.try_into()?;
        stat.st_gid = rustix_stat.st_gid.try_into()?;
        stat.st_rdev = rustix_stat.st_rdev.try_into()?;
        stat.st_size = rustix_stat.st_size.try_into()?;
        stat.st_blksize = rustix_stat.st_blksize.try_into()?;
        stat.st_blocks = rustix_stat.st_blocks.try_into()?;
        stat.st_atime = rustix_stat.st_atime.try_into()?;
        stat.st_atime_nsec = rustix_stat.st_atime_nsec.try_into()?;
        stat.st_mtime = rustix_stat.st_mtime.try_into()?;
        stat.st_mtime_nsec = rustix_stat.st_mtime_nsec.try_into()?;
        stat.st_ctime = rustix_stat.st_ctime as crate::time_t;
        stat.st_ctime_nsec = rustix_stat.st_ctime_nsec.try_into()?;
    }
    Ok(stat)
}

#[cfg_attr(
    all(target_os = "macos", any(target_arch = "x86", target_arch = "x86_64")),
    export_name = "stat$INODE64"
)]
#[cfg_attr(target_os = "netbsd", export_name = "__stat50")]
#[cfg_attr(
    all(target_os = "freebsd", any(freebsd11, freebsd10)),
    export_name = "stat@FBSD_1.0"
)]
#[cfg_attr(gnu_time_bits64, export_name = "__stat64_time64")]
#[cfg_attr(
    all(not(gnu_time_bits64), gnu_file_offset_bits64),
    export_name = "stat64"
)]
#[cfg_attr(musl_redir_time64, export_name = "__stat_time64")]
#[no_mangle]
unsafe extern "C" fn stat(pathname: *const c_char, stat_: *mut libc::stat) -> c_int {
    libc!(libc::stat(pathname, stat_));

    fstatat(libc::AT_FDCWD, pathname, stat_, 0)
}

#[no_mangle]
unsafe extern "C" fn stat64(pathname: *const c_char, stat_: *mut libc::stat64) -> c_int {
    libc!(libc::stat64(pathname, stat_));

    fstatat64(libc::AT_FDCWD, pathname, stat_, 0)
}

#[cfg_attr(
    all(target_os = "macos", any(target_arch = "x86", target_arch = "x86_64")),
    export_name = "lstat$INODE64"
)]
#[cfg_attr(target_os = "netbsd", export_name = "__lstat50")]
#[cfg_attr(
    all(target_os = "freebsd", any(freebsd11, freebsd10)),
    export_name = "lstat@FBSD_1.0"
)]
#[cfg_attr(gnu_time_bits64, export_name = "__lstat64_time64")]
#[cfg_attr(
    all(not(gnu_time_bits64), gnu_file_offset_bits64),
    export_name = "lstat64"
)]
#[cfg_attr(musl_redir_time64, export_name = "__lstat_time64")]
#[no_mangle]
unsafe extern "C" fn lstat(pathname: *const c_char, stat_: *mut libc::stat) -> c_int {
    libc!(libc::lstat(pathname, stat_));

    fstatat(libc::AT_FDCWD, pathname, stat_, libc::AT_SYMLINK_NOFOLLOW)
}

#[cfg_attr(gnu_time_bits64, export_name = "__lstat64_time64")]
#[cfg(not(target_os = "l4re"))]
#[no_mangle]
unsafe extern "C" fn lstat64(pathname: *const c_char, stat_: *mut libc::stat64) -> c_int {
    libc!(libc::lstat64(pathname, stat_));

    fstatat64(libc::AT_FDCWD, pathname, stat_, libc::AT_SYMLINK_NOFOLLOW)
}

#[cfg_attr(
    all(target_os = "macos", any(target_arch = "x86", target_arch = "x86_64")),
    export_name = "fstatat$INODE64"
)]
#[cfg_attr(
    all(target_os = "freebsd", any(freebsd11, freebsd10)),
    export_name = "fstatat@FBSD_1.1"
)]
#[cfg_attr(gnu_time_bits64, export_name = "__fstatat64_time64")]
#[cfg_attr(
    all(not(gnu_time_bits64), gnu_file_offset_bits64),
    export_name = "fstatat64"
)]
#[cfg(not(target_os = "l4re"))]
#[cfg_attr(musl_redir_time64, export_name = "__fstatat_time64")]
#[no_mangle]
unsafe extern "C" fn fstatat(
    fd: c_int,
    pathname: *const c_char,
    stat_: *mut libc::stat,
    flags: c_int,
) -> c_int {
    libc!(libc::fstatat(fd, pathname, stat_, flags));

    let flags = AtFlags::from_bits(flags as _).unwrap();
    let rustix_stat = match convert_res(rustix::fs::statat(
        BorrowedFd::borrow_raw(fd),
        CStr::from_ptr(pathname.cast()),
        flags,
    )) {
        Some(r) => r,
        None => return -1,
    };

    match rustix_stat_to_libc_stat(rustix_stat) {
        Ok(r) => {
            *stat_ = r;
            0
        }
        Err(_) => {
            set_errno(Errno(libc::EOVERFLOW));
            -1
        }
    }
}

#[no_mangle]
unsafe extern "C" fn fstatat64(
    fd: c_int,
    pathname: *const c_char,
    stat_: *mut libc::stat64,
    flags: c_int,
) -> c_int {
    libc!(libc::fstatat64(fd, pathname, stat_, flags));

    let flags = AtFlags::from_bits(flags as _).unwrap();
    match convert_res(rustix::fs::statat(
        BorrowedFd::borrow_raw(fd),
        CStr::from_ptr(pathname.cast()),
        flags,
    )) {
        Some(r) => {
            *stat_ = rustix_stat_to_libc_stat64(r).unwrap();
            0
        }
        None => -1,
    }
}

#[cfg_attr(
    all(target_os = "macos", any(target_arch = "x86", target_arch = "x86_64")),
    export_name = "fstat$INODE64"
)]
#[cfg_attr(target_os = "netbsd", export_name = "__fstat50")]
#[cfg_attr(
    all(target_os = "freebsd", any(freebsd11, freebsd10)),
    export_name = "fstat@FBSD_1.0"
)]
#[cfg_attr(gnu_time_bits64, export_name = "__fstat64_time64")]
#[cfg_attr(
    all(not(gnu_time_bits64), gnu_file_offset_bits64),
    export_name = "fstat64"
)]
#[cfg_attr(musl_redir_time64, export_name = "__fstat_time64")]
#[no_mangle]
unsafe extern "C" fn fstat(fd: c_int, stat_: *mut libc::stat) -> c_int {
    libc!(libc::fstat(fd, stat_));

    let rustix_stat = match convert_res(rustix::fs::fstat(BorrowedFd::borrow_raw(fd))) {
        Some(r) => r,
        None => return -1,
    };

    match rustix_stat_to_libc_stat(rustix_stat) {
        Ok(r) => {
            *stat_ = r;
            0
        }
        Err(_) => {
            set_errno(Errno(libc::EOVERFLOW));
            -1
        }
    }
}

#[no_mangle]
unsafe extern "C" fn fstat64(fd: c_int, stat_: *mut libc::stat64) -> c_int {
    libc!(libc::fstat64(fd, stat_));

    match convert_res(rustix::fs::fstat(BorrowedFd::borrow_raw(fd))) {
        Some(r) => {
            *stat_ = rustix_stat_to_libc_stat64(r).unwrap();
            0
        }
        None => -1,
    }
}

#[no_mangle]
unsafe extern "C" fn statfs64(path: *const c_char, stat_: *mut libc::statfs64) -> c_int {
    libc!(libc::statfs64(path, stat_));
    let stat_: *mut rustix::fs::StatFs = checked_cast!(stat_);

    match convert_res(rustix::fs::statfs(CStr::from_ptr(path.cast()))) {
        Some(r) => {
            *stat_ = r;
            0
        }
        None => -1,
    }
}

#[no_mangle]
unsafe extern "C" fn statfs(path: *const c_char, stat_: *mut libc::statfs) -> c_int {
    libc!(libc::statfs(path, stat_));

    match convert_res(rustix::fs::statfs(CStr::from_ptr(path.cast()))) {
        Some(r) => {
            #[cfg(target_os = "linux")]
            {
                let mut converted = core::mem::zeroed::<libc::statfs>();
                #[allow(clippy::useless_conversion)]
                {
                    converted.f_type = r.f_type.try_into().unwrap();
                    converted.f_bsize = r.f_bsize.try_into().unwrap();
                    converted.f_blocks = r.f_blocks.try_into().unwrap();
                    converted.f_bfree = r.f_bfree.try_into().unwrap();
                    converted.f_bavail = r.f_bavail.try_into().unwrap();
                    converted.f_files = r.f_files.try_into().unwrap();
                    converted.f_ffree = r.f_ffree.try_into().unwrap();
                    converted.f_namelen = r.f_namelen.try_into().unwrap();
                    converted.f_frsize = r.f_frsize.try_into().unwrap();
                }

                // The libc crate declares `f_fsid` with private fields,
                // perhaps because who even knows what this field means,
                // but understanding is not required for the job here.
                assert_eq!(size_of_val(&r.f_fsid), size_of_val(&converted.f_fsid));
                copy_nonoverlapping(
                    addr_of!(r.f_fsid).cast::<u8>(),
                    addr_of_mut!(converted.f_fsid).cast::<u8>(),
                    size_of_val(&r.f_fsid),
                );

                *stat_ = converted;
            }

            #[cfg(not(target_os = "linux"))]
            {
                *stat_ = r;
            }

            0
        }
        None => -1,
    }
}

#[no_mangle]
unsafe extern "C" fn fstatfs64(fd: c_int, stat_: *mut libc::statfs64) -> c_int {
    libc!(libc::fstatfs64(fd, stat_));
    let stat_: *mut rustix::fs::StatFs = checked_cast!(stat_);

    match convert_res(rustix::fs::fstatfs(BorrowedFd::borrow_raw(fd))) {
        Some(r) => {
            *stat_ = r;
            0
        }
        None => -1,
    }
}

#[no_mangle]
unsafe extern "C" fn fstatfs(fd: c_int, stat_: *mut libc::statfs) -> c_int {
    libc!(libc::fstatfs(fd, stat_));

    match convert_res(rustix::fs::fstatfs(BorrowedFd::borrow_raw(fd))) {
        Some(r) => {
            #[cfg(target_os = "linux")]
            {
                let mut converted = core::mem::zeroed::<libc::statfs>();
                #[allow(clippy::useless_conversion)]
                {
                    converted.f_type = r.f_type.try_into().unwrap();
                    converted.f_bsize = r.f_bsize.try_into().unwrap();
                    converted.f_blocks = r.f_blocks.try_into().unwrap();
                    converted.f_bfree = r.f_bfree.try_into().unwrap();
                    converted.f_bavail = r.f_bavail.try_into().unwrap();
                    converted.f_files = r.f_files.try_into().unwrap();
                    converted.f_ffree = r.f_ffree.try_into().unwrap();
                    converted.f_namelen = r.f_namelen.try_into().unwrap();
                    converted.f_frsize = r.f_frsize.try_into().unwrap();
                }

                // The libc crate declares `f_fsid` with private fields,
                // perhaps because who even knows what this field means,
                // but understanding is not required for the job here.
                assert_eq!(size_of_val(&r.f_fsid), size_of_val(&converted.f_fsid));
                copy_nonoverlapping(
                    addr_of!(r.f_fsid).cast::<u8>(),
                    addr_of_mut!(converted.f_fsid).cast::<u8>(),
                    size_of_val(&r.f_fsid),
                );

                *stat_ = converted;
            }

            #[cfg(not(target_os = "linux"))]
            {
                *stat_ = r;
            }

            0
        }
        None => -1,
    }
}

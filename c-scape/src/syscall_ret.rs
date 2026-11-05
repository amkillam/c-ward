macro_rules! syscall_ret_def {
    ($raw:expr, $func:ident, $ty:ty) => {
        #[inline(never)]
        pub(crate) fn $func(raw: $ty) -> $ty {
            const THRESHOLD: $ty = !((1 << 12) - 1) as $ty; // `-4096UL`
            if raw > THRESHOLD {
                let errno_value = -(raw as isize) as libc::c_int;
                errno::set_errno(errno::Errno(errno_value));
                <$ty>::MAX // -1
            } else {
                raw
            }
        }
    };
}

syscall_ret_def!(libc::c_int, syscall_ret_int, libc::c_int);
syscall_ret_def!(usize, syscall_ret_usize, usize);

use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_long, c_longlong, c_uint, c_ulong, c_ulonglong, c_void, VaList};
use core::ptr;
use errno::{set_errno, Errno};
use libc::FILE;

pub trait Source {
    unsafe fn next(&mut self) -> Option<u8>;
    unsafe fn unget(&mut self, b: u8);
}

struct StrSource {
    p: *const u8,
}

impl Source for StrSource {
    unsafe fn next(&mut self) -> Option<u8> {
        let b = *self.p;
        if b == 0 {
            None
        } else {
            self.p = self.p.add(1);
            Some(b)
        }
    }

    unsafe fn unget(&mut self, _b: u8) {
        self.p = self.p.sub(1);
    }
}

struct FileSource {
    f: *mut FILE,
}

impl Source for FileSource {
    unsafe fn next(&mut self) -> Option<u8> {
        let c = libc::fgetc(self.f);
        if c == libc::EOF {
            None
        } else {
            Some(c as u8)
        }
    }

    unsafe fn unget(&mut self, b: u8) {
        libc::ungetc(b as c_int, self.f);
    }
}

pub struct Scanner<S: Source> {
    src: S,
    consumed: usize,
    limit: usize,
    eof: bool,
}

impl<S: Source> Scanner<S> {
    pub unsafe fn new(src: S) -> Self {
        Self {
            src,
            consumed: 0,
            limit: usize::MAX,
            eof: false,
        }
    }

    #[inline]
    pub unsafe fn get(&mut self) -> Option<u8> {
        if self.limit == 0 {
            return None;
        }

        match self.src.next() {
            Some(b) => {
                self.limit -= 1;
                self.consumed += 1;
                Some(b)
            }
            None => {
                self.eof = true;
                None
            }
        }
    }

    #[inline]
    pub unsafe fn unget(&mut self, b: u8) {
        self.limit = self.limit.saturating_add(1);
        self.consumed = self.consumed.saturating_sub(1);
        self.eof = false;
        self.src.unget(b);
    }

    unsafe fn skip_spaces(&mut self) {
        self.limit = usize::MAX;
        loop {
            match self.get() {
                Some(b) if is_space(b) => {}
                Some(b) => {
                    self.unget(b);
                    break;
                }
                None => break,
            }
        }
    }
}

#[inline]
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

#[inline]
fn is_digit(b: u8) -> bool {
    b.is_ascii_digit()
}

#[inline]
fn is_xdigit(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

#[inline]
fn digit_value(b: u8) -> u32 {
    match b {
        b'0'..=b'9' => (b - b'0') as u32,
        b'a'..=b'f' => (b - b'a' + 10) as u32,
        b'A'..=b'F' => (b - b'A' + 10) as u32,
        _ => 0,
    }
}

unsafe fn scan_int<S: Source>(
    sc: &mut Scanner<S>,
    forced_base: u32,
    signed: bool,
) -> Option<(u64, bool)> {
    let mut neg = false;

    match sc.get() {
        Some(b'-') => neg = true,
        Some(b'+') => {}
        Some(b) => sc.unget(b),
        None => return None,
    }

    let base = forced_base;
    let mut value: u64 = 0;
    let mut any = false;

    if base == 0 {
        // %i: detect base.
        let first = sc.get()?;

        if first == b'0' {
            match sc.get() {
                Some(x) if x == b'x' || x == b'X' => {
                    match sc.get() {
                        Some(h) if is_xdigit(h) => {
                            // 0x followed by a hex digit: base 16.
                            value = digit_value(h) as u64;
                            any = true;
                            // Continue below with base = 16.
                            return finish_int(sc, 16, neg, signed, value, any);
                        }
                        Some(h) => {
                            // Not a hex digit: back up and treat as octal 0.
                            sc.unget(h);
                            sc.unget(x);
                            sc.unget(first);
                            return finish_int(sc, 8, neg, signed, 0, true);
                        }
                        None => {
                            sc.unget(x);
                            sc.unget(first);
                            return finish_int(sc, 8, neg, signed, 0, true);
                        }
                    }
                }
                Some(d) => {
                    sc.unget(d);
                    return finish_int(sc, 8, neg, signed, 0, true);
                }
                None => {
                    return finish_int(sc, 8, neg, signed, 0, true);
                }
            }
        }

        if is_digit(first) {
            value = digit_value(first) as u64;
            any = true;
            return finish_int(sc, 10, neg, signed, value, any);
        }

        sc.unget(first);
        return None;
    }

    // Explicit base.
    let first = sc.get()?;

    if base == 16 && first == b'0' {
        match sc.get() {
            Some(x) if x == b'x' || x == b'X' => match sc.get() {
                Some(h) if is_xdigit(h) => {
                    value = digit_value(h) as u64;
                    any = true;
                    return finish_int(sc, 16, neg, signed, value, any);
                }
                Some(h) => {
                    sc.unget(h);
                    sc.unget(x);
                    sc.unget(first);
                    return finish_int(sc, 16, neg, signed, 0, true);
                }
                None => {
                    sc.unget(x);
                    sc.unget(first);
                    return finish_int(sc, 16, neg, signed, 0, true);
                }
            },
            Some(d) => {
                sc.unget(d);
                return finish_int(sc, 16, neg, signed, 0, true);
            }
            None => {
                return finish_int(sc, 16, neg, signed, 0, true);
            }
        }
    }

    if is_xdigit(first) && digit_value(first) < base {
        value = digit_value(first) as u64;
        any = true;
        finish_int(sc, base, neg, signed, value, any)
    } else {
        sc.unget(first);
        None
    }
}

unsafe fn finish_int<S: Source>(
    sc: &mut Scanner<S>,
    base: u32,
    neg: bool,
    signed: bool,
    mut value: u64,
    mut any: bool,
) -> Option<(u64, bool)> {
    loop {
        let b = match sc.get() {
            Some(b) => b,
            None => break,
        };

        if is_xdigit(b) && digit_value(b) < base {
            value = value
                .wrapping_mul(base as u64)
                .wrapping_add(digit_value(b) as u64);
            any = true;
        } else {
            sc.unget(b);
            break;
        }
    }

    if any {
        Some((value, neg && signed))
    } else {
        None
    }
}

unsafe fn read_utf8<S: Source>(sc: &mut Scanner<S>) -> Option<(u32, [u8; 4], usize)> {
    let first = sc.get()?;

    let mut bytes = [0u8; 4];
    bytes[0] = first;

    if first < 0x80 {
        return Some((first as u32, bytes, 1));
    }

    let (need, mut value) = if first & 0xe0 == 0xc0 {
        (1usize, (first & 0x1f) as u32)
    } else if first & 0xf0 == 0xe0 {
        (2usize, (first & 0x0f) as u32)
    } else if first & 0xf8 == 0xf0 {
        (3usize, (first & 0x07) as u32)
    } else {
        return None;
    };

    for i in 0..need {
        let b = sc.get()?;
        bytes[i + 1] = b;
        if b & 0xc0 != 0x80 {
            return None;
        }
        value = (value << 6) | (b & 0x3f) as u32;
    }

    Some((value, bytes, need + 1))
}

unsafe fn unget_bytes<S: Source>(sc: &mut Scanner<S>, bytes: &[u8], len: usize) {
    for i in (0..len).rev() {
        sc.unget(bytes[i]);
    }
}

unsafe fn scan_float<S: Source>(sc: &mut Scanner<S>) -> Option<f64> {
    let mut neg = false;

    match sc.get() {
        Some(b'-') => neg = true,
        Some(b'+') => {}
        Some(b) => sc.unget(b),
        None => return None,
    }

    let first = sc.get()?;

    // inf / infinity
    if first.eq_ignore_ascii_case(&b'i') {
        let target = b"infinity";
        let mut consumed = Vec::new();
        consumed.push(first);
        let mut idx = 1usize;

        while idx < target.len() {
            match sc.get() {
                Some(b) if b.eq_ignore_ascii_case(&target[idx]) => {
                    consumed.push(b);
                    idx += 1;
                }
                Some(b) => {
                    sc.unget(b);
                    break;
                }
                None => break,
            }
        }

        if idx >= 3 {
            return Some(if neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            });
        }

        for b in consumed.iter().rev() {
            sc.unget(*b);
        }
    } else if first.eq_ignore_ascii_case(&b'n') {
        let target = b"nan";
        let mut consumed = Vec::new();
        consumed.push(first);
        let mut idx = 1usize;

        while idx < target.len() {
            match sc.get() {
                Some(b) if b.eq_ignore_ascii_case(&target[idx]) => {
                    consumed.push(b);
                    idx += 1;
                }
                Some(b) => {
                    sc.unget(b);
                    break;
                }
                None => break,
            }
        }

        if idx >= 3 {
            // Consume optional nan(n-char-sequence).
            if let Some(b) = sc.get() {
                if b == b'(' {
                    while let Some(b) = sc.get() {
                        if b == b')' {
                            break;
                        }
                        if !(b.is_ascii_alphanumeric() || b == b'_') {
                            sc.unget(b);
                            break;
                        }
                    }
                } else {
                    sc.unget(b);
                }
            }
            return Some(if neg { -f64::NAN } else { f64::NAN });
        }

        for b in consumed.iter().rev() {
            sc.unget(*b);
        }
    } else {
        sc.unget(first);
    }

    let mut body = Vec::new();

    let mut digits = 0usize;
    loop {
        match sc.get() {
            Some(b) if is_digit(b) => {
                body.push(b);
                digits += 1;
            }
            Some(b) => {
                sc.unget(b);
                break;
            }
            None => break,
        }
    }

    let mut hex = false;

    if digits == 1 && body[0] == b'0' {
        match sc.get() {
            Some(b'x') | Some(b'X') => {
                hex = true;
                body.clear();
                body.push(b'0');
                body.push(b'x');
            }
            Some(b) => sc.unget(b),
            None => {}
        }
    }

    if hex {
        let mut hex_digits = 0usize;

        loop {
            match sc.get() {
                Some(b) if is_xdigit(b) => {
                    body.push(b);
                    hex_digits += 1;
                }
                Some(b) => {
                    sc.unget(b);
                    break;
                }
                None => break,
            }
        }

        if let Some(b) = sc.get() {
            if b == b'.' {
                body.push(b);
                loop {
                    match sc.get() {
                        Some(b) if is_xdigit(b) => {
                            body.push(b);
                            hex_digits += 1;
                        }
                        Some(b) => {
                            sc.unget(b);
                            break;
                        }
                        None => break,
                    }
                }
            } else {
                sc.unget(b);
            }
        }

        let mut temp = Vec::new();
        if let Some(e) = sc.get() {
            if e == b'p' || e == b'P' {
                temp.push(e);

                if let Some(sign) = sc.get() {
                    if sign == b'+' || sign == b'-' {
                        temp.push(sign);
                    } else {
                        sc.unget(sign);
                    }
                }

                let mut exp_digits = 0usize;
                loop {
                    match sc.get() {
                        Some(b) if is_digit(b) => {
                            temp.push(b);
                            exp_digits += 1;
                        }
                        Some(b) => {
                            sc.unget(b);
                            break;
                        }
                        None => break,
                    }
                }

                if exp_digits > 0 {
                    body.extend_from_slice(&temp);
                } else {
                    for b in temp.iter().rev() {
                        sc.unget(*b);
                    }
                }
            } else {
                sc.unget(e);
            }
        }

        if hex_digits == 0 {
            return None;
        }

        if body.first() == Some(&b'.') {
            body.insert(0, b'0');
        }

        parse_hex_float(&body).map(|v| if neg { -v } else { v })
    } else {
        if let Some(b) = sc.get() {
            if b == b'.' {
                body.push(b);
                loop {
                    match sc.get() {
                        Some(b) if is_digit(b) => body.push(b),
                        Some(b) => {
                            sc.unget(b);
                            break;
                        }
                        None => break,
                    }
                }
            } else {
                sc.unget(b);
            }
        }

        let mut temp = Vec::new();
        if let Some(e) = sc.get() {
            if e == b'e' || e == b'E' {
                temp.push(e);

                if let Some(sign) = sc.get() {
                    if sign == b'+' || sign == b'-' {
                        temp.push(sign);
                    } else {
                        sc.unget(sign);
                    }
                }

                let mut exp_digits = 0usize;
                loop {
                    match sc.get() {
                        Some(b) if is_digit(b) => {
                            temp.push(b);
                            exp_digits += 1;
                        }
                        Some(b) => {
                            sc.unget(b);
                            break;
                        }
                        None => break,
                    }
                }

                if exp_digits > 0 {
                    body.extend_from_slice(&temp);
                } else {
                    for b in temp.iter().rev() {
                        sc.unget(*b);
                    }
                }
            } else {
                sc.unget(e);
            }
        }

        if body.is_empty() {
            return None;
        }

        if body.first() == Some(&b'.') {
            body.insert(0, b'0');
        }
        if body.last() == Some(&b'.') {
            body.push(b'0');
        }

        let s = core::str::from_utf8(&body).ok()?;
        let value = s.parse::<f64>().ok()?;
        Some(if neg { -value } else { value })
    }
}

fn parse_hex_float(buf: &[u8]) -> Option<f64> {
    let mut i = 0usize;
    let mut neg = false;

    if i < buf.len() && (buf[i] == b'-' || buf[i] == b'+') {
        neg = buf[i] == b'-';
        i += 1;
    }

    if i + 1 >= buf.len() || buf[i] != b'0' || (buf[i + 1] | 0x20) != b'x' {
        return None;
    }
    i += 2;

    let mut mantissa = 0u64;
    let mut frac_bits = 0i32;
    let mut seen_dot = false;
    let mut any = false;

    while i < buf.len() {
        let b = buf[i];

        if b == b'.' {
            if seen_dot {
                return None;
            }
            seen_dot = true;
            i += 1;
            continue;
        }

        if b == b'p' || b == b'P' {
            break;
        }

        if !is_xdigit(b) {
            return None;
        }

        any = true;
        mantissa = mantissa
            .wrapping_mul(16)
            .wrapping_add(digit_value(b) as u64);

        if seen_dot {
            frac_bits += 4;
        }

        i += 1;
    }

    if !any {
        return None;
    }

    let mut exp = 0i32;

    if i < buf.len() && (buf[i] == b'p' || buf[i] == b'P') {
        i += 1;
        let mut eneg = false;

        if i < buf.len() && (buf[i] == b'-' || buf[i] == b'+') {
            eneg = buf[i] == b'-';
            i += 1;
        }

        let mut any_exp = false;
        while i < buf.len() && is_digit(buf[i]) {
            any_exp = true;
            exp = exp
                .saturating_mul(10)
                .saturating_add((buf[i] - b'0') as i32);
            i += 1;
        }

        if !any_exp {
            return None;
        }

        if eneg {
            exp = -exp;
        }
    }

    exp -= frac_bits;
    let value = (mantissa as f64) * exp2(exp);
    Some(if neg { -value } else { value })
}

fn exp2(exp: i32) -> f64 {
    if exp >= 0 {
        (1u64 << exp.min(1023)) as f64
    } else {
        1.0 / ((1u64 << (-exp).min(1023)) as f64)
    }
}

const SIZE_HH: i32 = -2;
const SIZE_H: i32 = -1;
const SIZE_DEF: i32 = 0;
const SIZE_L: i32 = 1;
const SIZE_LL: i32 = 2;
const SIZE_BIG_L: i32 = 3;

unsafe fn store_int(dest: *mut c_void, size: i32, neg: bool, value: u64) {
    if dest.is_null() {
        return;
    }

    let signed = if neg {
        (value as i64).wrapping_neg()
    } else {
        value as i64
    };

    match size {
        SIZE_HH => *(dest as *mut c_char) = signed as c_char,
        SIZE_H => *(dest as *mut libc::c_short) = signed as libc::c_short,
        SIZE_DEF => *(dest as *mut c_int) = signed as c_int,
        SIZE_L => *(dest as *mut c_long) = signed as c_long,
        SIZE_LL => *(dest as *mut c_longlong) = signed as c_longlong,
        _ => *(dest as *mut c_int) = signed as c_int,
    }
}

unsafe fn store_uint(dest: *mut c_void, size: i32, value: u64) {
    if dest.is_null() {
        return;
    }

    match size {
        SIZE_HH => *(dest as *mut c_char) = value as c_char,
        SIZE_H => *(dest as *mut libc::c_ushort) = value as libc::c_ushort,
        SIZE_DEF => *(dest as *mut c_uint) = value as c_uint,
        SIZE_L => *(dest as *mut c_ulong) = value as c_ulong,
        SIZE_LL => *(dest as *mut c_ulonglong) = value as c_ulonglong,
        _ => *(dest as *mut c_uint) = value as c_uint,
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn store_long_double(dest: *mut c_void, value: f64) {
    // Encode an f64 into x87 80-bit extended precision stored in a 16-byte
    // ABI slot (bytes 0..10: little-endian 80-bit value, bytes 10..16: zeroed).
    const F64_EXP_BIAS: i32 = 1023;
    const F80_EXP_BIAS: i32 = 16383;
    const F80_EXP_MAX: i32 = 0x7fff;
    const F80_INT_BIT: u64 = 1u64 << 63;
    const F80_QNAN_BIT: u64 = 1u64 << 62;

    let bits = value.to_bits();
    let sign = ((bits >> 63) & 1) as u16;
    let exp = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & 0x000f_ffff_ffff_ffff;

    let (f80_exp, f80_sig): (u16, u64) = if exp == 0 {
        if frac == 0 {
            // +/-0.0
            (0, 0)
        } else {
            // Subnormal f64 -> normalized x87 extended precision.
            let mut m = frac;
            let mut e = 1 - F64_EXP_BIAS;
            while (m & (1u64 << 52)) == 0 {
                m <<= 1;
                e -= 1;
            }
            let biased_exp = e + F80_EXP_BIAS;
            if biased_exp <= 0 {
                // Underflow to signed zero (or minimal subnormal if desired).
                (0, 0)
            } else {
                (biased_exp as u16, m << 11)
            }
        }
    } else if exp == 0x7ff {
        if frac == 0 {
            // +/-Infinity
            (F80_EXP_MAX as u16, F80_INT_BIT)
        } else {
            // NaN: preserve payload and set explicit integer + quiet bits.
            let payload = frac << 11;
            let is_quiet = (frac & (1u64 << 51)) != 0;
            let mut sig = F80_INT_BIT | payload;
            if is_quiet {
                sig |= F80_QNAN_BIT;
            }
            (F80_EXP_MAX as u16, sig)
        }
    } else {
        // Normal f64 (always fits in x87 exponent range [-16382, +16383]).
        let unbiased_exp = exp - F64_EXP_BIAS;
        let biased_exp = (unbiased_exp + F80_EXP_BIAS) as u16;
        let sig = F80_INT_BIT | (frac << 11);
        (biased_exp, sig)
    };

    let mut bytes = [0u8; 16];
    bytes[0..8].copy_from_slice(&f80_sig.to_le_bytes());
    let se = (sign << 15) | (f80_exp & 0x7fff);
    bytes[8..10].copy_from_slice(&se.to_le_bytes());

    ptr::copy_nonoverlapping(bytes.as_ptr(), dest.cast::<u8>(), 16);
}

#[cfg(not(target_arch = "x86_64"))]
unsafe fn store_long_double(dest: *mut c_void, value: f64) {
    // Encode an f64 into IEEE 754 binary128 (quadruple precision, 16 bytes),
    // used by `long double` on AArch64, RISC-V, LoongArch, s390x, and modern ppc64le Linux.
    const F64_EXP_BIAS: i32 = 1023;
    const F128_EXP_BIAS: i32 = 16383;
    const F128_EXP_MAX: u128 = 0x7fff;
    const F128_QNAN_BIT: u128 = 1u128 << 111;

    let bits = value.to_bits();
    let sign = ((bits >> 63) & 1) as u128;
    let exp = ((bits >> 52) & 0x7ff) as i32;
    let frac = (bits & 0x000f_ffff_ffff_ffff) as u128;

    let word: u128 = if exp == 0 {
        if frac == 0 {
            // +/-0.0
            sign << 127
        } else {
            // Subnormal f64 -> normalized binary128.
            let mut m = frac;
            let mut e = 1 - F64_EXP_BIAS;
            while (m & (1u128 << 52)) == 0 {
                m <<= 1;
                e -= 1;
            }
            let biased_exp = (e + F128_EXP_BIAS) as u128;
            let f128_frac = (m & ((1u128 << 52) - 1)) << (112 - 52);
            (sign << 127) | (biased_exp << 112) | f128_frac
        }
    } else if exp == 0x7ff {
        if frac == 0 {
            // +/-Infinity
            (sign << 127) | (F128_EXP_MAX << 112)
        } else {
            // NaN: preserve payload and quiet bit.
            let payload = frac << (112 - 52);
            let is_quiet = (frac & (1u128 << 51)) != 0;
            let mut f128_frac = payload;
            if is_quiet {
                f128_frac |= F128_QNAN_BIT;
            }
            (sign << 127) | (F128_EXP_MAX << 112) | f128_frac
        }
    } else {
        // Normal f64
        let unbiased_exp = exp - F64_EXP_BIAS;
        let biased_exp = (unbiased_exp + F128_EXP_BIAS) as u128;
        let f128_frac = frac << (112 - 52);
        (sign << 127) | (biased_exp << 112) | f128_frac
    };

    let bytes = word.to_le_bytes();
    ptr::copy_nonoverlapping(bytes.as_ptr(), dest.cast::<u8>(), 16);
}

unsafe fn store_float(dest: *mut c_void, size: i32, value: f64) {
    if dest.is_null() {
        return;
    }

    match size {
        SIZE_DEF => *(dest as *mut f32) = value as f32,
        SIZE_L => *(dest as *mut f64) = value,
        SIZE_BIG_L => store_long_double(dest, value),
        _ => *(dest as *mut f32) = value as f32,
    }
}

unsafe fn store_n(dest: *mut c_void, size: i32, count: usize) {
    if dest.is_null() {
        return;
    }

    match size {
        SIZE_HH => *(dest as *mut c_char) = count as c_char,
        SIZE_H => *(dest as *mut libc::c_short) = count as libc::c_short,
        SIZE_DEF => *(dest as *mut c_int) = count as c_int,
        SIZE_L => *(dest as *mut c_long) = count as c_long,
        SIZE_LL => *(dest as *mut c_longlong) = count as c_longlong,
        _ => *(dest as *mut c_int) = count as c_int,
    }
}

unsafe fn finish_narrow(dest: *mut c_void, alloc: bool, data: &[u8], nul: bool) -> bool {
    let len = data.len();

    if alloc {
        let size = len + if nul { 1 } else { 0 };
        let size = size.max(1);
        let buf = libc::malloc(size).cast::<u8>();

        if buf.is_null() {
            set_errno(Errno(libc::ENOMEM));
            return false;
        }

        ptr::copy_nonoverlapping(data.as_ptr(), buf, len);
        if nul {
            *buf.add(len) = 0;
        }

        *(dest as *mut *mut c_void) = buf.cast();
    } else {
        let d = dest.cast::<u8>();
        ptr::copy_nonoverlapping(data.as_ptr(), d, len);
        if nul {
            *d.add(len) = 0;
        }
    }

    true
}

unsafe fn finish_wide(dest: *mut c_void, alloc: bool, data: &[u32], nul: bool) -> bool {
    let len = data.len();
    let total = len + if nul { 1 } else { 0 };

    if alloc {
        let bytes = total
            .checked_mul(core::mem::size_of::<libc::wchar_t>())
            .unwrap_or(usize::MAX);

        let buf = libc::malloc(bytes.max(1)).cast::<libc::wchar_t>();
        if buf.is_null() {
            set_errno(Errno(libc::ENOMEM));
            return false;
        }

        for (i, ch) in data.iter().enumerate() {
            *buf.add(i) = *ch as libc::wchar_t;
        }
        if nul {
            *buf.add(len) = 0;
        }

        *(dest as *mut *mut c_void) = buf.cast();
    } else {
        let d = dest.cast::<libc::wchar_t>();
        for (i, ch) in data.iter().enumerate() {
            *d.add(i) = *ch as libc::wchar_t;
        }
        if nul {
            *d.add(len) = 0;
        }
    }

    true
}

struct Scanset {
    ranges: Vec<(u32, u32)>,
    invert: bool,
}

impl Scanset {
    fn contains(&self, ch: u32) -> bool {
        let hit = self
            .ranges
            .iter()
            .any(|&(start, end)| ch >= start && ch <= end);
        hit != self.invert
    }
}

unsafe fn parse_scanset(mut p: *mut u8) -> Option<(Scanset, *mut u8)> {
    let mut invert = false;

    if *p == b'^' {
        invert = true;
        p = p.add(1);
    }

    let mut ranges = Vec::new();
    let mut first = true;

    while *p != 0 {
        let c = *p;

        if c == b']' && !first {
            break;
        }
        first = false;

        let start = c as u32;
        p = p.add(1);

        if *p == b'-' && *p.add(1) != 0 && *p.add(1) != b']' {
            let end = *p.add(1) as u32;
            p = p.add(2);
            ranges.push((start, end));
        } else {
            ranges.push((start, start));
        }
    }

    if *p == 0 {
        return None;
    }

    p = p.add(1); // skip ']'

    Some((Scanset { ranges, invert }, p))
}

pub(crate) unsafe fn scanf_internal<S: Source>(
    sc: &mut Scanner<S>,
    format: *const u8,
    mut ap: VaList<'_>,
) -> c_int {
    let mut matches = 0;
    let mut p = format as *mut u8;

    while *p != 0 {
        let c = *p;
        p = p.add(1);

        if is_space(c) {
            sc.skip_spaces();
            continue;
        }

        if c != b'%' {
            sc.limit = 1;
            match sc.get() {
                Some(b) if b == c => {}
                Some(b) => {
                    sc.unget(b);
                    break;
                }
                None => break,
            }
            continue;
        }

        // '%' seen.
        if *p == b'%' {
            p = p.add(1);
            sc.limit = 1;
            match sc.get() {
                Some(b'%') => {}
                Some(b) => {
                    sc.unget(b);
                    break;
                }
                None => break,
            }
            continue;
        }

        let mut suppress = false;
        let mut positional: Option<usize> = None;

        if *p == b'*' {
            suppress = true;
            p = p.add(1);
        } else {
            let mut q = p;
            let mut pos = 0usize;

            while is_digit(*q) {
                pos = pos * 10 + (*q - b'0') as usize;
                q = q.add(1);
            }

            if *q == b'$' && pos != 0 {
                positional = Some(pos);
                p = q.add(1);
            }
        }

        let mut alloc = false;

        if *p == b'm' {
            alloc = true;
            p = p.add(1);
        }

        let mut width: usize = 0;
        while is_digit(*p) {
            width = width * 10 + (*p - b'0') as usize;
            p = p.add(1);
        }
        let width_opt = if width == 0 { None } else { Some(width) };

        if *p == b'm' {
            alloc = true;
            p = p.add(1);
        }

        if suppress {
            alloc = false;
        }

        let mut size = SIZE_DEF;

        match *p {
            b'h' => {
                p = p.add(1);
                if *p == b'h' {
                    p = p.add(1);
                    size = SIZE_HH;
                } else {
                    size = SIZE_H;
                }
            }
            b'l' => {
                p = p.add(1);
                if *p == b'l' {
                    p = p.add(1);
                    size = SIZE_LL;
                } else {
                    size = SIZE_L;
                }
            }
            b'j' => {
                p = p.add(1);
                size = SIZE_LL;
            }
            b'z' | b't' => {
                p = p.add(1);
                size = SIZE_L;
            }
            b'L' => {
                p = p.add(1);
                size = SIZE_BIG_L;
            }
            _ => {}
        }

        let spec = *p;
        p = p.add(1);

        let dest: *mut c_void = if suppress {
            ptr::null_mut()
        } else if let Some(n) = positional {
            let mut copy = ap.clone();
            for _ in 1..n {
                let _: *mut c_void = copy.next_arg();
            }
            copy.next_arg()
        } else {
            ap.next_arg()
        };

        match spec {
            b'n' => {
                store_n(dest, size, sc.consumed);
                // %n does not increment the assignment count.
                continue;
            }

            b'd' | b'i' | b'o' | b'u' | b'x' | b'X' => {
                sc.skip_spaces();

                let base = match spec {
                    b'o' => 8,
                    b'x' | b'X' => 16,
                    b'i' => 0,
                    _ => 10,
                };
                let signed = matches!(spec, b'd' | b'i');

                sc.limit = width_opt.unwrap_or(usize::MAX);

                match scan_int(sc, base, signed) {
                    Some((value, neg)) => {
                        if signed {
                            store_int(dest, size, neg, value);
                        } else {
                            store_uint(dest, size, value);
                        }

                        if !suppress {
                            matches += 1;
                        }
                    }
                    None => break,
                }
            }

            b'p' => {
                sc.skip_spaces();
                sc.limit = width_opt.unwrap_or(usize::MAX);

                match scan_int(sc, 16, false) {
                    Some((value, _)) => {
                        if !dest.is_null() {
                            *(dest as *mut *mut c_void) = value as usize as *mut c_void;
                        }
                        if !suppress {
                            matches += 1;
                        }
                    }
                    None => break,
                }
            }

            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                sc.skip_spaces();
                sc.limit = width_opt.unwrap_or(usize::MAX);

                match scan_float(sc) {
                    Some(value) => {
                        store_float(dest, size, value);
                        if !suppress {
                            matches += 1;
                        }
                    }
                    None => break,
                }
            }

            b'c' | b'C' => {
                let wide = spec == b'C' || size == SIZE_L;
                let count = width_opt.unwrap_or(1);
                sc.limit = count;

                if wide {
                    let mut data = Vec::new();

                    for _ in 0..count {
                        match read_utf8(sc) {
                            Some((ch, _, _)) => data.push(ch),
                            None => break,
                        }
                    }

                    if data.len() != count {
                        break;
                    }

                    if !finish_wide(dest, alloc, &data, alloc) {
                        break;
                    }
                } else {
                    let mut data = Vec::new();

                    for _ in 0..count {
                        match sc.get() {
                            Some(b) => data.push(b),
                            None => break,
                        }
                    }

                    if data.len() != count {
                        break;
                    }

                    if !finish_narrow(dest, alloc, &data, alloc) {
                        break;
                    }
                }

                if !suppress {
                    matches += 1;
                }
            }

            b's' | b'S' => {
                let wide = spec == b'S' || size == SIZE_L;
                sc.skip_spaces();
                sc.limit = width_opt.unwrap_or(usize::MAX);

                if wide {
                    let mut data = Vec::new();

                    loop {
                        let (ch, bytes, len) = match read_utf8(sc) {
                            Some(v) => v,
                            None => break,
                        };

                        let is_ws = char::from_u32(ch).map_or(false, |c| c.is_whitespace());

                        if is_ws {
                            unget_bytes(sc, &bytes, len);
                            break;
                        }

                        data.push(ch);
                    }

                    if data.is_empty() {
                        break;
                    }

                    if !finish_wide(dest, alloc, &data, true) {
                        break;
                    }
                } else {
                    let mut data = Vec::new();

                    loop {
                        match sc.get() {
                            Some(b) => {
                                if is_space(b) {
                                    sc.unget(b);
                                    break;
                                }
                                data.push(b);
                            }
                            None => break,
                        }
                    }

                    if data.is_empty() {
                        break;
                    }

                    if !finish_narrow(dest, alloc, &data, true) {
                        break;
                    }
                }

                if !suppress {
                    matches += 1;
                }
            }

            b'[' => {
                let (set, next) = match parse_scanset(p) {
                    Some(v) => v,
                    None => break,
                };
                p = next;

                // %[ does not skip leading whitespace.
                sc.limit = width_opt.unwrap_or(usize::MAX);

                let wide = size == SIZE_L;

                if wide {
                    let mut data = Vec::new();

                    loop {
                        let (ch, bytes, len) = match read_utf8(sc) {
                            Some(v) => v,
                            None => break,
                        };

                        if !set.contains(ch) {
                            unget_bytes(sc, &bytes, len);
                            break;
                        }

                        data.push(ch);
                    }

                    if data.is_empty() {
                        break;
                    }

                    if !finish_wide(dest, alloc, &data, true) {
                        break;
                    }
                } else {
                    let mut data = Vec::new();

                    loop {
                        match sc.get() {
                            Some(b) => {
                                if !set.contains(b as u32) {
                                    sc.unget(b);
                                    break;
                                }
                                data.push(b);
                            }
                            None => break,
                        }
                    }

                    if data.is_empty() {
                        break;
                    }

                    if !finish_narrow(dest, alloc, &data, true) {
                        break;
                    }
                }

                if !suppress {
                    matches += 1;
                }
            }

            _ => break,
        }
    }

    if matches == 0 && sc.eof {
        -1
    } else {
        matches
    }
}

#[no_mangle]
pub unsafe extern "C" fn vsscanf(s: *const c_char, format: *const c_char, ap: VaList<'_>) -> c_int {
    let mut sc = Scanner::new(StrSource { p: s.cast::<u8>() });
    scanf_internal(&mut sc, format.cast::<u8>(), ap)
}

#[no_mangle]
pub unsafe extern "C" fn vfscanf(
    stream: *mut FILE,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    let mut sc = Scanner::new(FileSource { f: stream });
    scanf_internal(&mut sc, format.cast::<u8>(), ap)
}

#[no_mangle]
pub unsafe extern "C" fn vscanf(format: *const c_char, ap: VaList<'_>) -> c_int {
    vfscanf(super::stdin, format, ap)
}

#[no_mangle]
pub unsafe extern "C" fn sscanf(s: *const c_char, format: *const c_char, args: ...) -> c_int {
    libc!(libc::sscanf(s, format, args));
    vsscanf(s, format, args)
}

#[no_mangle]
pub unsafe extern "C" fn __isoc99_sscanf(
    s: *const c_char,
    format: *const c_char,
    args: ...
) -> c_int {
    vsscanf(s, format, args)
}

#[no_mangle]
pub unsafe extern "C" fn __isoc99_vsscanf(
    s: *const c_char,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    vsscanf(s, format, ap)
}

#[no_mangle]
pub unsafe extern "C" fn fscanf(stream: *mut FILE, format: *const c_char, args: ...) -> c_int {
    libc!(libc::fscanf(stream, format, args));
    vfscanf(stream, format, args)
}

#[no_mangle]
pub unsafe extern "C" fn __isoc99_fscanf(
    stream: *mut FILE,
    format: *const c_char,
    args: ...
) -> c_int {
    vfscanf(stream, format, args)
}

#[no_mangle]
pub unsafe extern "C" fn __isoc99_vfscanf(
    stream: *mut FILE,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    vfscanf(stream, format, ap)
}

#[no_mangle]
pub unsafe extern "C" fn scanf(format: *const c_char, args: ...) -> c_int {
    libc!(libc::scanf(format, args));
    vscanf(format, args)
}

#[no_mangle]
pub unsafe extern "C" fn __isoc99_scanf(format: *const c_char, args: ...) -> c_int {
    vscanf(format, args)
}

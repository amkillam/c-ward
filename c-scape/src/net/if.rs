use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_uint, c_void};
use core::mem::size_of;
use core::ptr;
use errno::{set_errno, Errno};
use rustix::fd::AsRawFd as _;
use rustix::io;
use syscalls::{raw_syscall, Sysno};

use crate::convert_res;

const IFNAMSIZ: usize = 16;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ROOT: u16 = 0x100;
const NLM_F_MATCH: u16 = 0x200;
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;

const IFLA_ADDRESS: u16 = 1;
const IFLA_BROADCAST: u16 = 2;
const IFLA_IFNAME: u16 = 3;
const IFLA_STATS: u16 = 7;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;
const IFA_BROADCAST: u16 = 4;

#[repr(C)]
pub(crate) struct Nlmsghdr {
    pub nlmsg_len: u32,
    pub nlmsg_type: u16,
    pub nlmsg_flags: u16,
    pub nlmsg_seq: u32,
    pub nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Ifinfomsg {
    pub ifi_family: u8,
    pub __ifi_pad: u8,
    pub ifi_type: u16,
    pub ifi_index: i32,
    pub ifi_flags: u32,
    pub ifi_change: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Ifaddrmsg {
    pub ifa_family: u8,
    pub ifa_prefixlen: u8,
    pub ifa_flags: u8,
    pub ifa_scope: u8,
    pub ifa_index: u32,
}

#[repr(C)]
struct Rtattr {
    rta_len: u16,
    rta_type: u16,
}

#[repr(C)]
struct Rtgenmsg {
    rtgen_family: u8,
}

#[repr(C)]
struct NlReq {
    nlh: Nlmsghdr,
    g: Rtgenmsg,
}

#[inline]
pub(crate) fn nl_align(len: usize) -> usize {
    (len + 3) & !3
}

#[inline]
pub(crate) unsafe fn read_struct<T: Copy>(msg: &[u8], offset: usize) -> T {
    ptr::read_unaligned(msg.as_ptr().add(offset).cast::<T>())
}

#[inline]
pub(crate) unsafe fn nl_payload<'a>(msg: &'a [u8]) -> &'a [u8] {
    let h = &*(msg.as_ptr().cast::<Nlmsghdr>());
    &msg[size_of::<Nlmsghdr>()..h.nlmsg_len as usize]
}

/// Parse rtnetlink attributes following `payload_len` bytes of message payload.
pub(crate) unsafe fn nl_attrs<'a>(msg: &'a [u8], payload_len: usize) -> Vec<(u16, &'a [u8])> {
    let h = &*(msg.as_ptr().cast::<Nlmsghdr>());
    let end = h.nlmsg_len as usize;
    let mut off = size_of::<Nlmsghdr>() + nl_align(payload_len);
    let mut attrs = Vec::new();

    while off + size_of::<Rtattr>() <= end {
        let rta = &*(msg.as_ptr().add(off).cast::<Rtattr>());
        if rta.rta_len < size_of::<Rtattr>() as u16 {
            break;
        }
        let attr_len = rta.rta_len as usize;
        if off + attr_len > end {
            break;
        }
        let data_start = off + size_of::<Rtattr>();
        let data_end = off + attr_len;
        attrs.push((rta.rta_type, &msg[data_start..data_end]));
        off += nl_align(attr_len);
    }

    attrs
}

unsafe fn nl_socket() -> io::Result<c_int> {
    let fd = raw_syscall!(
        Sysno::socket,
        libc::AF_NETLINK as usize,
        (libc::SOCK_RAW | libc::SOCK_CLOEXEC) as usize,
        0usize
    ) as isize;

    if fd < 0 {
        Err(io::Errno::from_raw_os_error((-fd) as i32))
    } else {
        Ok(fd as c_int)
    }
}

unsafe fn nl_close(fd: c_int) {
    let _ = raw_syscall!(Sysno::close, fd as usize);
}

unsafe fn nl_send(fd: c_int, buf: &[u8]) -> io::Result<()> {
    let ret = raw_syscall!(
        Sysno::sendto,
        fd as usize,
        buf.as_ptr() as usize,
        buf.len(),
        0usize,
        0usize,
        0usize
    ) as isize;

    if ret < 0 {
        Err(io::Errno::from_raw_os_error((-ret) as i32))
    } else {
        Ok(())
    }
}

unsafe fn nl_recv(fd: c_int, buf: &mut [u8]) -> io::Result<usize> {
    let ret = raw_syscall!(
        Sysno::recvfrom,
        fd as usize,
        buf.as_mut_ptr() as usize,
        buf.len(),
        libc::MSG_DONTWAIT as usize,
        0usize,
        0usize
    ) as isize;

    if ret < 0 {
        Err(io::Errno::from_raw_os_error((-ret) as i32))
    } else {
        Ok(ret as usize)
    }
}

pub(crate) type NlCallback = unsafe fn(ctx: *mut c_void, msg: &[u8]) -> io::Result<()>;

unsafe fn nl_dump(
    fd: c_int,
    seq: u32,
    msg_type: u16,
    af: c_int,
    cb: NlCallback,
    ctx: *mut c_void,
) -> io::Result<()> {
    let mut req: NlReq = core::mem::zeroed();
    req.nlh.nlmsg_len = size_of::<NlReq>() as u32;
    req.nlh.nlmsg_type = msg_type;
    req.nlh.nlmsg_flags = NLM_F_DUMP | NLM_F_REQUEST;
    req.nlh.nlmsg_seq = seq;
    req.g.rtgen_family = af as u8;

    let bytes = core::slice::from_raw_parts(&req as *const NlReq as *const u8, size_of::<NlReq>());
    nl_send(fd, bytes)?;

    let mut buf = [0u8; 8192];
    loop {
        let n = nl_recv(fd, &mut buf)?;
        if n == 0 {
            return Err(io::Errno::from_raw_os_error(libc::EIO));
        }

        let mut off = 0usize;
        while off + size_of::<Nlmsghdr>() <= n {
            let h = &*(buf.as_ptr().add(off).cast::<Nlmsghdr>());
            let len = h.nlmsg_len as usize;
            if len < size_of::<Nlmsghdr>() || off + len > n {
                break;
            }

            let msg = &buf[off..off + len];

            match h.nlmsg_type {
                NLMSG_DONE => return Ok(()),
                NLMSG_ERROR => {
                    let err = read_struct::<i32>(msg, size_of::<Nlmsghdr>());
                    if err == 0 {
                        return Ok(());
                    }
                    return Err(io::Errno::from_raw_os_error(-err));
                }
                _ => cb(ctx, msg)?,
            }

            off += nl_align(len);
        }
    }
}

/// Enumerate links and addresses with rtnetlink.  `link_af` is used for
/// `RTM_GETLINK` and `addr_af` for `RTM_GETADDR`.
pub(crate) unsafe fn nl_enumerate(
    link_af: c_int,
    addr_af: c_int,
    cb: NlCallback,
    ctx: *mut c_void,
) -> io::Result<()> {
    let fd = nl_socket()?;
    let result = nl_dump(fd, 1, RTM_GETLINK, link_af, cb, ctx)
        .and_then(|()| nl_dump(fd, 2, RTM_GETADDR, addr_af, cb, ctx));
    nl_close(fd);
    result
}

#[inline]
unsafe fn ioctl_ifreq(fd: c_int, request: libc::c_ulong, ifr: *mut libc::ifreq) -> io::Result<()> {
    let ret = raw_syscall!(Sysno::ioctl, fd as usize, request as usize, ifr as usize) as isize;

    if ret < 0 {
        Err(io::Errno::from_raw_os_error((-ret) as i32))
    } else {
        Ok(())
    }
}

#[inline]
unsafe fn ifreq_name(ifr: *mut libc::ifreq) -> *mut u8 {
    ifr.cast::<u8>()
}

#[inline]
unsafe fn ifreq_union(ifr: *mut libc::ifreq) -> *mut u8 {
    ifr.cast::<u8>().add(IFNAMSIZ)
}

#[inline]
unsafe fn set_ifreq_name(ifr: *mut libc::ifreq, name: &[u8]) {
    let len = core::cmp::min(name.len(), IFNAMSIZ - 1);
    ptr::write_bytes(ifreq_name(ifr), 0, IFNAMSIZ);
    ptr::copy_nonoverlapping(name.as_ptr(), ifreq_name(ifr), len);
}

#[no_mangle]
pub unsafe extern "C" fn if_nametoindex(ifname: *const c_char) -> c_uint {
    libc!(libc::if_nametoindex(ifname));

    if ifname.is_null() {
        set_errno(Errno(libc::EFAULT));
        return 0;
    }

    let name = core::ffi::CStr::from_ptr(ifname).to_bytes();
    let fd = match convert_res(rustix::net::socket(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::DGRAM,
        None,
    )) {
        Some(fd) => fd,
        None => return 0,
    };

    let mut ifr: libc::ifreq = core::mem::zeroed();
    set_ifreq_name(&mut ifr, name);

    match convert_res(ioctl_ifreq(fd.as_raw_fd(), libc::SIOCGIFINDEX, &mut ifr)) {
        Some(()) => {
            let index = ptr::read_unaligned(ifreq_union(&mut ifr).cast::<c_int>());
            index as c_uint
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn if_indextoname(ifindex: c_uint, ifname: *mut c_char) -> *mut c_char {
    libc!(libc::if_indextoname(ifindex, ifname));

    if ifname.is_null() {
        set_errno(Errno(libc::EFAULT));
        return ptr::null_mut();
    }

    let fd = match convert_res(rustix::net::socket(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::DGRAM,
        None,
    )) {
        Some(fd) => fd,
        None => return ptr::null_mut(),
    };

    let mut ifr: libc::ifreq = core::mem::zeroed();
    ptr::write_unaligned(ifreq_union(&mut ifr).cast::<c_int>(), ifindex as c_int);

    match convert_res(ioctl_ifreq(fd.as_raw_fd(), libc::SIOCGIFNAME, &mut ifr)) {
        Some(()) => {
            let src = ifreq_name(&mut ifr);
            let mut len = 0usize;
            while len < IFNAMSIZ && *src.add(len) != 0 {
                len += 1;
            }
            ptr::copy_nonoverlapping(src, ifname.cast::<u8>(), len);
            *ifname.add(len) = 0;
            ifname
        }
        None => ptr::null_mut(),
    }
}

struct NameEntry {
    index: c_uint,
    name: Vec<u8>,
}

struct NameIndexCtx {
    list: Vec<NameEntry>,
}

unsafe fn nameindex_cb(ctx: *mut c_void, msg: &[u8]) -> io::Result<()> {
    let ctx = &mut *(ctx.cast::<NameIndexCtx>());
    let h = &*(msg.as_ptr().cast::<Nlmsghdr>());

    let (index, wanted_type, payload_len) = match h.nlmsg_type {
        RTM_NEWLINK => {
            let ifi = read_struct::<Ifinfomsg>(msg, size_of::<Nlmsghdr>());
            (ifi.ifi_index as c_uint, IFLA_IFNAME, size_of::<Ifinfomsg>())
        }
        RTM_NEWADDR => {
            let ifa = read_struct::<Ifaddrmsg>(msg, size_of::<Nlmsghdr>());
            (ifa.ifa_index, IFA_LABEL, size_of::<Ifaddrmsg>())
        }
        _ => return Ok(()),
    };

    for (ty, data) in nl_attrs(msg, payload_len) {
        if ty != wanted_type {
            continue;
        }

        // Attribute data includes the terminating NUL.
        let name_len = data.len().saturating_sub(1);
        if name_len == 0 || name_len >= IFNAMSIZ {
            continue;
        }
        let name = &data[..name_len];

        let duplicate = ctx
            .list
            .iter()
            .any(|e| e.index == index && e.name.as_slice() == name);
        if duplicate {
            continue;
        }

        ctx.list.push(NameEntry {
            index,
            name: name.to_vec(),
        });
    }

    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn if_nameindex() -> *mut libc::if_nameindex {
    libc!(libc::if_nameindex());

    let mut ctx = NameIndexCtx { list: Vec::new() };

    if convert_res(nl_enumerate(
        libc::AF_UNSPEC,
        libc::AF_INET,
        nameindex_cb,
        &mut ctx as *mut _ as *mut c_void,
    ))
    .is_none()
    {
        return ptr::null_mut();
    }

    let count = ctx.list.len();
    let str_bytes: usize = ctx.list.iter().map(|e| e.name.len() + 1).sum();
    let total = (count + 1) * size_of::<libc::if_nameindex>() + str_bytes;

    let raw = libc::malloc(total).cast::<u8>();
    if raw.is_null() {
        set_errno(Errno(libc::ENOMEM));
        return ptr::null_mut();
    }

    let array = raw.cast::<libc::if_nameindex>();
    let mut strings = raw.add((count + 1) * size_of::<libc::if_nameindex>());

    for (i, entry) in ctx.list.iter().enumerate() {
        let name_ptr = strings.cast::<c_char>();
        ptr::copy_nonoverlapping(entry.name.as_ptr(), strings, entry.name.len());
        *strings.add(entry.name.len()) = 0;
        strings = strings.add(entry.name.len() + 1);

        *array.add(i) = libc::if_nameindex {
            if_index: entry.index,
            if_name: name_ptr,
        };
    }

    *array.add(count) = libc::if_nameindex {
        if_index: 0,
        if_name: ptr::null_mut(),
    };

    array
}

#[no_mangle]
pub unsafe extern "C" fn if_freenameindex(ptr: *mut libc::if_nameindex) {
    libc!(libc::if_freenameindex(ptr));

    if !ptr.is_null() {
        libc::free(ptr.cast());
    }
}

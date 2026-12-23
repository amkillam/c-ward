use core::ffi::{c_char, c_int, c_uint, c_void};
use core::mem::size_of;
use core::ptr;
use errno::{set_errno, Errno};

use crate::convert_res;
use crate::net::r#if::{nl_attrs, nl_enumerate, read_struct, Ifaddrmsg, Ifinfomsg, Nlmsghdr};

const IFNAMSIZ: usize = 16;
const IFADDRS_HASH_SIZE: usize = 64;

const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;

const IFLA_ADDRESS: u16 = 1;
const IFLA_BROADCAST: u16 = 2;
const IFLA_IFNAME: u16 = 3;
const IFLA_STATS: u16 = 7;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;
const IFA_BROADCAST: u16 = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrLlHack {
    sll_family: u16,
    sll_protocol: u16,
    sll_ifindex: i32,
    sll_hatype: u16,
    sll_pkttype: u8,
    sll_halen: u8,
    sll_addr: [u8; 24],
}

#[repr(C)]
union SockAny {
    sa: libc::sockaddr,
    ll: SockAddrLlHack,
    v4: libc::sockaddr_in,
    v6: libc::sockaddr_in6,
}

#[repr(C)]
struct IfaddrsStorage {
    ifa: libc::ifaddrs,
    hash_next: *mut IfaddrsStorage,
    addr: SockAny,
    netmask: SockAny,
    ifu: SockAny,
    index: c_uint,
    name: [c_char; IFNAMSIZ + 1],
}

struct IfaddrsCtx {
    first: *mut IfaddrsStorage,
    last: *mut IfaddrsStorage,
    hash: [*mut IfaddrsStorage; IFADDRS_HASH_SIZE],
}

unsafe fn copy_addr(
    out: *mut *mut libc::sockaddr,
    af: u8,
    storage: *mut SockAny,
    data: &[u8],
    ifindex: c_uint,
) {
    let storage = &mut *storage;

    match af as c_int {
        libc::AF_INET => {
            if data.len() < 4 {
                return;
            }
            storage.v4 = core::mem::zeroed();
            storage.v4.sin_family = libc::AF_INET as u16;
            ptr::copy_nonoverlapping(
                data.as_ptr(),
                ptr::addr_of_mut!(storage.v4.sin_addr) as *mut u8,
                4,
            );
            *out = ptr::addr_of_mut!(storage.sa);
        }
        libc::AF_INET6 => {
            if data.len() < 16 {
                return;
            }
            storage.v6 = core::mem::zeroed();
            storage.v6.sin6_family = libc::AF_INET6 as u16;
            ptr::copy_nonoverlapping(
                data.as_ptr(),
                ptr::addr_of_mut!(storage.v6.sin6_addr) as *mut u8,
                16,
            );

            let bytes = &storage.v6.sin6_addr.s6_addr;
            let link_local = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80;
            let mc_link_local = bytes[0] == 0xff && (bytes[1] & 0x0f) == 0x02;
            if link_local || mc_link_local {
                storage.v6.sin6_scope_id = ifindex;
            }

            *out = ptr::addr_of_mut!(storage.sa);
        }
        _ => {}
    }
}

unsafe fn gen_netmask(out: *mut *mut libc::sockaddr, af: u8, storage: *mut SockAny, prefixlen: u8) {
    let mut addr = [0u8; 16];
    let prefix = core::cmp::min(prefixlen as usize, 128);
    let whole = prefix / 8;
    for b in addr.iter_mut().take(whole) {
        *b = 0xff;
    }
    if whole < addr.len() && prefix % 8 != 0 {
        addr[whole] = 0xff << (8 - prefix % 8);
    }
    copy_addr(out, af, storage, &addr, 0);
}

unsafe fn copy_lladdr(
    out: *mut *mut libc::sockaddr,
    storage: *mut SockAny,
    data: &[u8],
    ifindex: c_uint,
    hatype: u16,
) {
    if data.len() > 24 {
        return;
    }
    let storage = &mut *storage;
    storage.ll = SockAddrLlHack {
        sll_family: libc::AF_PACKET as u16,
        sll_protocol: 0,
        sll_ifindex: ifindex as i32,
        sll_hatype: hatype,
        sll_pkttype: 0,
        sll_halen: data.len() as u8,
        sll_addr: [0; 24],
    };
    ptr::copy_nonoverlapping(data.as_ptr(), storage.ll.sll_addr.as_mut_ptr(), data.len());
    *out = ptr::addr_of_mut!(storage.sa);
}

unsafe fn find_link(ctx: &IfaddrsCtx, index: c_uint) -> *mut IfaddrsStorage {
    let mut p = ctx.hash[index as usize % IFADDRS_HASH_SIZE];
    while !p.is_null() {
        if (*p).index == index {
            return p;
        }
        p = (*p).hash_next;
    }
    ptr::null_mut()
}

unsafe fn add_node(ctx: &mut IfaddrsCtx, node: *mut IfaddrsStorage) {
    if ctx.first.is_null() {
        ctx.first = node;
    } else {
        (*ctx.last).ifa.ifa_next = ptr::addr_of_mut!((*node).ifa);
    }
    ctx.last = node;
}

unsafe fn ifaddr_cb(ctx: *mut c_void, msg: &[u8]) -> rustix::io::Result<()> {
    let ctx = &mut *(ctx.cast::<IfaddrsCtx>());
    let h = &*(msg.as_ptr().cast::<Nlmsghdr>());

    match h.nlmsg_type {
        RTM_NEWLINK => {
            let ifi = read_struct::<Ifinfomsg>(msg, size_of::<Nlmsghdr>());

            let mut stats_len = 0usize;
            for (ty, data) in nl_attrs(msg, size_of::<Ifinfomsg>()) {
                if ty == IFLA_STATS {
                    stats_len = data.len();
                    break;
                }
            }

            let total = size_of::<IfaddrsStorage>() + stats_len;
            let raw = libc::calloc(1, total).cast::<IfaddrsStorage>();
            if raw.is_null() {
                return Err(rustix::io::Errno::from_raw_os_error(libc::ENOMEM));
            }

            (*raw).index = ifi.ifi_index as c_uint;
            (*raw).ifa.ifa_flags = ifi.ifi_flags;

            for (ty, data) in nl_attrs(msg, size_of::<Ifinfomsg>()) {
                match ty {
                    IFLA_IFNAME => {
                        if data.len() < (*raw).name.len() {
                            ptr::copy_nonoverlapping(
                                data.as_ptr(),
                                (*raw).name.as_mut_ptr().cast::<u8>(),
                                data.len(),
                            );
                            (*raw).ifa.ifa_name = (*raw).name.as_mut_ptr();
                        }
                    }
                    IFLA_ADDRESS => {
                        copy_lladdr(
                            &mut (*raw).ifa.ifa_addr,
                            &mut (*raw).addr,
                            data,
                            ifi.ifi_index as c_uint,
                            ifi.ifi_type,
                        );
                    }
                    IFLA_BROADCAST => {
                        copy_lladdr(
                            &mut (*raw).ifa.ifa_ifu,
                            &mut (*raw).ifu,
                            data,
                            ifi.ifi_index as c_uint,
                            ifi.ifi_type,
                        );
                    }
                    IFLA_STATS => {
                        let dst = raw.add(1).cast::<u8>();
                        ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
                        (*raw).ifa.ifa_data = dst.cast::<c_void>();
                    }
                    _ => {}
                }
            }

            if !(*raw).ifa.ifa_name.is_null() {
                let bucket = (*raw).index as usize % IFADDRS_HASH_SIZE;
                (*raw).hash_next = ctx.hash[bucket];
                ctx.hash[bucket] = raw;
                add_node(ctx, raw);
            } else {
                libc::free(raw.cast());
            }
        }

        RTM_NEWADDR => {
            let ifa = read_struct::<Ifaddrmsg>(msg, size_of::<Nlmsghdr>());
            let link = find_link(ctx, ifa.ifa_index);
            if link.is_null() {
                return Ok(());
            }

            let raw = libc::calloc(1, size_of::<IfaddrsStorage>()).cast::<IfaddrsStorage>();
            if raw.is_null() {
                return Err(rustix::io::Errno::from_raw_os_error(libc::ENOMEM));
            }

            (*raw).index = ifa.ifa_index;
            (*raw).ifa.ifa_flags = (*link).ifa.ifa_flags;
            (*raw).ifa.ifa_name = (*link).ifa.ifa_name;

            let mut local: Option<&[u8]> = None;
            let mut peer: Option<&[u8]> = None;
            let mut broadcast: Option<&[u8]> = None;

            for (ty, data) in nl_attrs(msg, size_of::<Ifaddrmsg>()) {
                match ty {
                    IFA_LOCAL => local = Some(data),
                    IFA_ADDRESS => peer = Some(data),
                    IFA_BROADCAST => broadcast = Some(data),
                    IFA_LABEL if data.len() < (*raw).name.len() => {
                        ptr::copy_nonoverlapping(
                            data.as_ptr(),
                            (*raw).name.as_mut_ptr().cast::<u8>(),
                            data.len(),
                        );
                        (*raw).ifa.ifa_name = (*raw).name.as_mut_ptr();
                    }
                    _ => {}
                }
            }

            // For point-to-point interfaces IFA_ADDRESS is the peer and
            // IFA_LOCAL is the local address.  For ordinary interfaces they
            // are identical.  If only IFA_ADDRESS is present, use it as the
            // local address.
            let (local_data, peer_data) = match (local, peer) {
                (Some(l), Some(p)) => (l, Some(p)),
                (Some(l), None) => (l, broadcast),
                (None, Some(a)) => (a, broadcast),
                (None, None) => {
                    libc::free(raw.cast());
                    return Ok(());
                }
            };

            copy_addr(
                &mut (*raw).ifa.ifa_addr,
                ifa.ifa_family,
                &mut (*raw).addr,
                local_data,
                ifa.ifa_index,
            );

            if let Some(peer_data) = peer_data {
                copy_addr(
                    &mut (*raw).ifa.ifa_ifu,
                    ifa.ifa_family,
                    &mut (*raw).ifu,
                    peer_data,
                    ifa.ifa_index,
                );
            }

            if !(*raw).ifa.ifa_addr.is_null() {
                gen_netmask(
                    &mut (*raw).ifa.ifa_netmask,
                    ifa.ifa_family,
                    &mut (*raw).netmask,
                    ifa.ifa_prefixlen,
                );
            }

            if !(*raw).ifa.ifa_name.is_null() {
                add_node(ctx, raw);
            } else {
                libc::free(raw.cast());
            }
        }

        _ => {}
    }

    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn getifaddrs(ifap: *mut *mut libc::ifaddrs) -> c_int {
    libc!(libc::getifaddrs(ifap));

    if ifap.is_null() {
        set_errno(Errno(libc::EFAULT));
        return -1;
    }

    let mut ctx = IfaddrsCtx {
        first: ptr::null_mut(),
        last: ptr::null_mut(),
        hash: [ptr::null_mut(); IFADDRS_HASH_SIZE],
    };

    match convert_res(nl_enumerate(
        libc::AF_UNSPEC,
        libc::AF_UNSPEC,
        ifaddr_cb,
        &mut ctx as *mut _ as *mut c_void,
    )) {
        Some(()) => {
            *ifap = if ctx.first.is_null() {
                ptr::null_mut()
            } else {
                ctx.first.cast::<libc::ifaddrs>()
            };
            0
        }
        None => {
            freeifaddrs(ctx.first.cast::<libc::ifaddrs>());
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn freeifaddrs(ifa: *mut libc::ifaddrs) {
    libc!(libc::freeifaddrs(ifa));

    let mut p = ifa;
    while !p.is_null() {
        let next = (*p).ifa_next;
        libc::free(p.cast());
        p = next;
    }
}

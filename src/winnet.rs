//! Windows network configuration through the IP Helper API (`GetAdaptersAddresses`, `GetNetworkParams`).
//!
//! Compared with higher level crates this reads *every* adapter, reports why nothing was found, and also
//! returns the DNS search list.

use crate::servers::Found;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

/// DNS servers, search suffixes and diagnostic notes.
pub fn discover() -> (Vec<Found>, Vec<String>, Vec<String>) {
    let mut found = Vec::new();
    let mut search: Vec<String> = Vec::new();
    let mut notes = Vec::new();

    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    let mut rc = 0u32;
    for _ in 0..5 {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: `buf` is at least `size` bytes long and 8-byte aligned.
        rc = unsafe {
            GetAdaptersAddresses(
                0,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if rc != ERROR_BUFFER_OVERFLOW {
            break;
        }
    }
    if rc == 0 {
        let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !p.is_null() {
            // SAFETY: the linked list was written by GetAdaptersAddresses into `buf`, which outlives this loop.
            let a = unsafe { &*p };
            let name = wide(a.FriendlyName);
            let up = a.OperStatus == IfOperStatusUp;
            let gateway = !a.FirstGatewayAddress.is_null();
            let suffix = wide(a.DnsSuffix);
            if up && !suffix.is_empty() && !search.contains(&suffix) {
                search.push(suffix);
            }
            let mut d = a.FirstDnsServerAddress;
            while !d.is_null() {
                let e = unsafe { &*d };
                if let Some(ip) = sockaddr_ip(
                    e.Address.lpSockaddr as *const u8,
                    e.Address.iSockaddrLength as usize,
                ) {
                    found.push(Found {
                        ip,
                        source: format!("adapter '{name}'"),
                        up,
                        gateway,
                    });
                }
                d = e.Next;
            }
            p = a.Next;
        }
    } else {
        notes.push(format!("GetAdaptersAddresses failed (Win32 error {rc})"));
    }

    // Second source: the legacy global list (also contains the primary DNS suffix).
    let mut size: u32 = 0;
    // SAFETY: a null buffer only asks for the required size.
    unsafe { GetNetworkParams(std::ptr::null_mut(), &mut size) };
    if size > 0 {
        let mut fb = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: `fb` holds `size` bytes, 8-byte aligned.
        let rc = unsafe { GetNetworkParams(fb.as_mut_ptr() as *mut FIXED_INFO_W2KSP1, &mut size) };
        if rc == 0 {
            let fi = unsafe { &*(fb.as_ptr() as *const FIXED_INFO_W2KSP1) };
            let dom: String = fi
                .DomainName
                .iter()
                .take_while(|&&c| c != 0)
                .map(|&c| c as u8 as char)
                .collect();
            if !dom.is_empty() && !search.contains(&dom) {
                search.insert(0, dom);
            }
            let mut node: *const IP_ADDR_STRING = &fi.DnsServerList;
            while !node.is_null() {
                let n = unsafe { &*node };
                let s: String = n
                    .IpAddress
                    .String
                    .iter()
                    .take_while(|&&c| c != 0)
                    .map(|&c| c as u8 as char)
                    .collect();
                if let Ok(ip) = s.trim().parse::<IpAddr>() {
                    found.push(Found {
                        ip,
                        source: "GetNetworkParams".into(),
                        up: true,
                        gateway: true,
                    });
                }
                node = n.Next;
            }
        } else {
            notes.push(format!("GetNetworkParams failed (Win32 error {rc})"));
        }
    }
    (found, search, notes)
}

fn wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut v = Vec::new();
    // SAFETY: Windows returns NUL-terminated wide strings; the length is capped defensively.
    unsafe {
        let mut i = 0;
        while i < 512 && *p.add(i) != 0 {
            v.push(*p.add(i));
            i += 1;
        }
    }
    String::from_utf16_lossy(&v)
}

fn sockaddr_ip(p: *const u8, len: usize) -> Option<IpAddr> {
    if p.is_null() || len < 2 {
        return None;
    }
    // SAFETY: Windows guarantees `len` readable bytes behind the pointer.
    let s = unsafe { std::slice::from_raw_parts(p, len) };
    match u16::from_ne_bytes([s[0], s[1]]) {
        2 if len >= 8 => Some(IpAddr::V4(Ipv4Addr::new(s[4], s[5], s[6], s[7]))),
        23 if len >= 24 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&s[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

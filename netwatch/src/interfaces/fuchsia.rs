//! Network interfaces on Fuchsia.
//!
//! `netdev` has no Fuchsia backend, so this module talks to the OS directly:
//!
//! - [`get_state`] enumerates interfaces and their addresses with `getifaddrs`,
//!   which Fuchsia's libc implements over the netstack socket API.
//! - [`default_route`] matches the local address the OS picks for an off-link
//!   destination against the enumerated interface addresses, as on illumos.
//! - [`home_router`] is not implemented: there is no home router on Fuchsia, so
//!   it always returns `None`.
//!
//! `getifaddrs` on Fuchsia returns one entry per interface address and does not
//! expose hardware addresses or IPv6 address flags. Those fields therefore stay
//! `None` and at their defaults.

use std::{
    collections::HashMap,
    ffi::CStr,
    net::{Ipv4Addr, Ipv6Addr},
    ptr,
};
#[cfg(fuchsia)]
use std::{
    ffi::CString,
    net::{IpAddr, SocketAddr, UdpSocket},
};

#[cfg(fuchsia)]
use super::{DefaultRouteDetails, HomeRouter, State};
use super::{Interface, IpNet, Ipv4Net, Ipv6AddrFlags, Ipv6Net};
#[cfg(fuchsia)]
use crate::ip::LocalAddresses;

const FULL_PREFIX_V4: u8 = 32;
const FULL_PREFIX_V6: u8 = 128;

/// Returns the prefix length encoded by an IPv4 netmask, if the mask is contiguous.
fn prefix_len_v4(mask: [u8; 4]) -> Option<u8> {
    let bits = u32::from_be_bytes(mask);
    let len = bits.leading_ones();
    let expected = match len {
        0 => 0,
        32 => u32::MAX,
        n => u32::MAX << (32 - n),
    };
    (bits == expected).then_some(len as u8)
}

/// Returns the prefix length encoded by an IPv6 netmask, if the mask is contiguous.
fn prefix_len_v6(mask: [u8; 16]) -> Option<u8> {
    let bits = u128::from_be_bytes(mask);
    let len = bits.leading_ones();
    let expected = match len {
        0 => 0,
        128 => u128::MAX,
        n => u128::MAX << (128 - n),
    };
    (bits == expected).then_some(len as u8)
}

/// Parses a `getifaddrs(3)` IPv4 or IPv6 address and netmask into an [`IpNet`].
///
/// Returns `None` for unsupported address families, malformed netmasks, or a
/// netmask whose family does not match the address.
///
/// # Safety
///
/// `addr` and `netmask` must either be null or point to valid `sockaddr`
/// structures of the family advertised by their `sa_family` field.
unsafe fn ip_net_from_ifaddrs(
    addr: *const libc::sockaddr,
    netmask: *const libc::sockaddr,
) -> Option<IpNet> {
    if addr.is_null() {
        return None;
    }
    let family = unsafe { (*addr).sa_family as libc::c_int };
    match family {
        libc::AF_INET => {
            let sin = unsafe { ptr::read_unaligned(addr.cast::<libc::sockaddr_in>()) };
            let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            let prefix = if netmask.is_null() {
                FULL_PREFIX_V4
            } else {
                if unsafe { (*netmask).sa_family as libc::c_int } != libc::AF_INET {
                    return None;
                }
                let mask = unsafe { ptr::read_unaligned(netmask.cast::<libc::sockaddr_in>()) };
                prefix_len_v4(mask.sin_addr.s_addr.to_ne_bytes())?
            };
            let net = Ipv4Net::new(ip, prefix).ok()?;
            Some(IpNet::V4(net))
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { ptr::read_unaligned(addr.cast::<libc::sockaddr_in6>()) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let prefix = if netmask.is_null() {
                FULL_PREFIX_V6
            } else {
                if unsafe { (*netmask).sa_family as libc::c_int } != libc::AF_INET6 {
                    return None;
                }
                let mask = unsafe { ptr::read_unaligned(netmask.cast::<libc::sockaddr_in6>()) };
                prefix_len_v6(mask.sin6_addr.s6_addr)?
            };
            let net = Ipv6Net::new(ip, prefix).ok()?;
            Some(IpNet::V6 {
                net,
                scope_id: sin6.sin6_scope_id,
                // getifaddrs on Fuchsia does not report IPv6 address flags.
                flags: Ipv6AddrFlags::default(),
            })
        }
        _ => None,
    }
}

/// Collects `getifaddrs(3)` entries into one [`Interface`] per interface name.
///
/// Fuchsia's `getifaddrs` returns one entry per address, so entries with the
/// same interface name are merged. `index_of` is only called once per distinct
/// interface.
///
/// # Safety
///
/// `ifap` must be null or a valid linked list returned by `getifaddrs(3)`.
unsafe fn collect_interfaces(
    ifap: *mut libc::ifaddrs,
    mut index_of: impl FnMut(&str) -> u32,
) -> Vec<Interface> {
    struct Builder {
        name: String,
        index: u32,
        flags: u32,
        addrs: Vec<IpNet>,
    }

    let mut builders: HashMap<String, Builder> = HashMap::new();
    let mut current = ifap;
    while !current.is_null() {
        let ifa = unsafe { &*current };
        current = ifa.ifa_next;
        if ifa.ifa_name.is_null() {
            continue;
        }
        let name = match unsafe { CStr::from_ptr(ifa.ifa_name) }.to_str() {
            Ok(name) => name,
            Err(_) => continue,
        };
        let addr = unsafe { ip_net_from_ifaddrs(ifa.ifa_addr, ifa.ifa_netmask) };
        let builder = builders.entry(name.to_owned()).or_insert_with(|| Builder {
            name: name.to_owned(),
            index: index_of(name),
            flags: 0,
            addrs: Vec::new(),
        });
        builder.flags |= ifa.ifa_flags;
        if let Some(addr) = addr {
            builder.addrs.push(addr);
        }
    }

    let mut interfaces: Vec<Interface> = builders
        .into_values()
        .map(|mut builder| {
            builder.addrs.sort_by_key(IpNet::addr);
            Interface {
                name: builder.name,
                index: builder.index,
                flags: builder.flags,
                // getifaddrs on Fuchsia does not report hardware addresses.
                mac_addr: None,
                addrs: builder.addrs,
            }
        })
        .collect();
    interfaces.sort_by(|a, b| (a.index, a.name()).cmp(&(b.index, b.name())));
    interfaces
}

#[cfg(fuchsia)]
fn interface_index(name: &str) -> u32 {
    CString::new(name)
        .ok()
        .map(|name| unsafe { libc::if_nametoindex(name.as_ptr()) })
        .unwrap_or(0)
}

#[cfg(fuchsia)]
fn get_interfaces() -> Option<Vec<Interface>> {
    let mut ifap: *mut libc::ifaddrs = ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return None;
    }
    let interfaces = unsafe { collect_interfaces(ifap, interface_index) };
    unsafe { libc::freeifaddrs(ifap) };
    Some(interfaces)
}

#[cfg(fuchsia)]
fn source_address_for(destination: IpAddr) -> Option<IpAddr> {
    let bind = match destination {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let socket = UdpSocket::bind(SocketAddr::new(bind, 0)).ok()?;
    socket.connect(SocketAddr::new(destination, 1)).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then_some(ip)
}

/// Returns the local address the OS selects for an off-link destination.
#[cfg(fuchsia)]
fn local_ip() -> Option<IpAddr> {
    const IPV4_PROBE: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 254, 254, 254));
    const IPV6_PROBE: IpAddr = IpAddr::V6(Ipv6Addr::new(
        0xfdff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
    ));
    source_address_for(IPV4_PROBE).or_else(|| source_address_for(IPV6_PROBE))
}

#[cfg(fuchsia)]
pub(super) async fn get_state() -> State {
    let interfaces = get_interfaces().unwrap_or_default();
    super::state_from_interfaces(interfaces).await
}

/// Finds the default route's interface by matching the local address the OS
/// picks for an off-link destination against each interface's addresses.
#[cfg(fuchsia)]
#[allow(
    clippy::unused_async,
    reason = "same signature as `default_route` on every other platform"
)]
pub(super) async fn default_route() -> Option<DefaultRouteDetails> {
    let local_ip = local_ip()?;
    let interfaces = get_interfaces()?;
    interfaces
        .into_iter()
        .find(|iface| iface.addrs().any(|net| net.addr() == local_ip))
        .map(|iface| DefaultRouteDetails {
            interface_name: iface.name().to_string(),
        })
}

/// Not implemented on Fuchsia: always returns `None`, so `portmapper` reports
/// `NoGateway` and does not attempt port mapping.
#[cfg(fuchsia)]
pub(super) fn home_router() -> Option<HomeRouter> {
    None
}

#[cfg(fuchsia)]
impl LocalAddresses {
    /// Returns the machine's IP addresses, enumerated with `getifaddrs`.
    pub fn new() -> Self {
        let interfaces = get_interfaces().unwrap_or_default();
        super::local_addresses(&interfaces)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::CString,
        net::{Ipv4Addr, Ipv6Addr},
    };

    use super::*;

    // Boxes keep the addresses of the fake libc structures stable as the
    // vectors grow, because the linked list stores pointers to them.
    #[allow(clippy::vec_box)]
    struct FakeIfaddrs {
        _names: Vec<CString>,
        _v4: Vec<Box<libc::sockaddr_in>>,
        _v6: Vec<Box<libc::sockaddr_in6>>,
        _other: Vec<Box<libc::sockaddr>>,
        nodes: Vec<Box<libc::ifaddrs>>,
    }

    impl FakeIfaddrs {
        fn new() -> Self {
            Self {
                _names: Vec::new(),
                _v4: Vec::new(),
                _v6: Vec::new(),
                _other: Vec::new(),
                nodes: Vec::new(),
            }
        }

        fn push_v4(&mut self, name: &str, flags: u32, addr: [u8; 4], netmask: Option<[u8; 4]>) {
            let addr = {
                let mut sa: Box<libc::sockaddr_in> = Box::new(unsafe { std::mem::zeroed() });
                sa.sin_family = libc::AF_INET as _;
                sa.sin_addr.s_addr = u32::from_ne_bytes(addr);
                let ptr = &mut *sa as *mut libc::sockaddr_in as *mut libc::sockaddr;
                self._v4.push(sa);
                ptr
            };
            let netmask = match netmask {
                Some(mask) => {
                    let mut sa: Box<libc::sockaddr_in> = Box::new(unsafe { std::mem::zeroed() });
                    sa.sin_family = libc::AF_INET as _;
                    sa.sin_addr.s_addr = u32::from_ne_bytes(mask);
                    let ptr = &mut *sa as *mut libc::sockaddr_in as *mut libc::sockaddr;
                    self._v4.push(sa);
                    ptr
                }
                None => ptr::null_mut(),
            };
            self.push_node(name, flags, addr, netmask);
        }

        fn push_v6(
            &mut self,
            name: &str,
            flags: u32,
            addr: [u8; 16],
            netmask: Option<[u8; 16]>,
            scope_id: u32,
        ) {
            let addr = {
                let mut sa: Box<libc::sockaddr_in6> = Box::new(unsafe { std::mem::zeroed() });
                sa.sin6_family = libc::AF_INET6 as _;
                sa.sin6_addr.s6_addr = addr;
                sa.sin6_scope_id = scope_id;
                let ptr = &mut *sa as *mut libc::sockaddr_in6 as *mut libc::sockaddr;
                self._v6.push(sa);
                ptr
            };
            let netmask = match netmask {
                Some(mask) => {
                    let mut sa: Box<libc::sockaddr_in6> = Box::new(unsafe { std::mem::zeroed() });
                    sa.sin6_family = libc::AF_INET6 as _;
                    sa.sin6_addr.s6_addr = mask;
                    let ptr = &mut *sa as *mut libc::sockaddr_in6 as *mut libc::sockaddr;
                    self._v6.push(sa);
                    ptr
                }
                None => ptr::null_mut(),
            };
            self.push_node(name, flags, addr, netmask);
        }

        fn push_null_addr(&mut self, name: &str, flags: u32) {
            self.push_node(name, flags, ptr::null_mut(), ptr::null_mut());
        }

        fn push_other_family(&mut self, name: &str, flags: u32, family: libc::c_int) {
            let mut sa: Box<libc::sockaddr> = Box::new(unsafe { std::mem::zeroed() });
            sa.sa_family = family as _;
            let ptr = &mut *sa as *mut libc::sockaddr;
            self._other.push(sa);
            self.push_node(name, flags, ptr, ptr::null_mut());
        }

        fn push_node(
            &mut self,
            name: &str,
            flags: u32,
            addr: *mut libc::sockaddr,
            netmask: *mut libc::sockaddr,
        ) {
            let name = CString::new(name).unwrap();
            let mut node: Box<libc::ifaddrs> = Box::new(unsafe { std::mem::zeroed() });
            node.ifa_name = name.as_ptr() as *mut libc::c_char;
            node.ifa_flags = flags;
            node.ifa_addr = addr;
            node.ifa_netmask = netmask;
            self._names.push(name);
            self.nodes.push(node);
        }

        fn collect(&mut self, mut index_of: impl FnMut(&str) -> u32) -> Vec<Interface> {
            let ptrs: Vec<*mut libc::ifaddrs> = self
                .nodes
                .iter_mut()
                .map(|node| &mut **node as *mut libc::ifaddrs)
                .collect();
            for pair in ptrs.windows(2) {
                unsafe { (*pair[0]).ifa_next = pair[1] };
            }
            let first = ptrs.first().copied().unwrap_or(ptr::null_mut());
            unsafe { collect_interfaces(first, &mut index_of) }
        }
    }

    #[test]
    fn test_prefix_len_v4() {
        assert_eq!(prefix_len_v4([0, 0, 0, 0]), Some(0));
        assert_eq!(prefix_len_v4([255, 0, 0, 0]), Some(8));
        assert_eq!(prefix_len_v4([255, 255, 255, 0]), Some(24));
        assert_eq!(prefix_len_v4([255, 255, 255, 255]), Some(32));
        assert_eq!(prefix_len_v4([255, 0, 255, 0]), None);
        assert_eq!(prefix_len_v4([0, 255, 0, 0]), None);
    }

    #[test]
    fn test_prefix_len_v6() {
        assert_eq!(prefix_len_v6([0; 16]), Some(0));
        let mut mask = [0u8; 16];
        mask[..8].fill(0xff);
        assert_eq!(prefix_len_v6(mask), Some(64));
        assert_eq!(prefix_len_v6([0xff; 16]), Some(128));
        let mut bad = [0u8; 16];
        bad[0] = 0xff;
        bad[2] = 0xff;
        assert_eq!(prefix_len_v6(bad), None);
    }

    #[test]
    fn test_collect_interfaces_groups_and_sorts() {
        const IFF_UP: u32 = 0x1;
        const IFF_RUNNING: u32 = 0x40;
        const IFF_LOOPBACK: u32 = 0x8;

        let mut fake = FakeIfaddrs::new();
        fake.push_v4(
            "eth0",
            IFF_UP | IFF_RUNNING,
            [192, 168, 1, 10],
            Some([255, 255, 255, 0]),
        );
        let mut v6_mask = [0u8; 16];
        v6_mask[..8].fill(0xff);
        fake.push_v6(
            "eth0",
            IFF_UP | IFF_RUNNING,
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            Some(v6_mask),
            7,
        );
        fake.push_v4(
            "lo",
            IFF_UP | IFF_LOOPBACK,
            [127, 0, 0, 1],
            Some([255, 0, 0, 0]),
        );
        fake.push_v4(
            "eth0",
            IFF_UP | IFF_RUNNING,
            [10, 0, 0, 5],
            Some([255, 255, 255, 255]),
        );

        let mut looked_up = Vec::new();
        let interfaces = fake.collect(|name| {
            looked_up.push(name.to_string());
            match name {
                "lo" => 1,
                "eth0" => 2,
                _ => 0,
            }
        });

        assert_eq!(looked_up, vec!["eth0", "lo"]);
        assert_eq!(interfaces.len(), 2);

        let lo = &interfaces[0];
        assert_eq!(lo.name(), "lo");
        assert_eq!(lo.index, 1);
        assert!(lo.is_up());
        assert_eq!(lo.mac_addr, None);
        let lo_addrs: Vec<IpNet> = lo.addrs().collect();
        assert_eq!(
            lo_addrs,
            vec![IpNet::V4(
                Ipv4Net::new(Ipv4Addr::new(127, 0, 0, 1), 8).unwrap()
            )]
        );

        let eth0 = &interfaces[1];
        assert_eq!(eth0.name(), "eth0");
        assert_eq!(eth0.index, 2);
        assert!(eth0.is_up());
        assert_eq!(eth0.mac_addr, None);
        let eth0_addrs: Vec<IpNet> = eth0.addrs().collect();
        assert_eq!(eth0_addrs.len(), 3);
        assert_eq!(
            eth0_addrs[0],
            IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 5), 32).unwrap())
        );
        assert_eq!(
            eth0_addrs[1],
            IpNet::V4(Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 10), 24).unwrap())
        );
        assert_eq!(
            eth0_addrs[2],
            IpNet::V6 {
                net: Ipv6Net::new("fe80::1".parse::<Ipv6Addr>().unwrap(), 64).unwrap(),
                scope_id: 7,
                flags: Ipv6AddrFlags::default(),
            }
        );
    }

    #[test]
    fn test_collect_interfaces_ignores_invalid_entries() {
        let mut fake = FakeIfaddrs::new();
        fake.push_v4("eth0", 0x1, [192, 0, 2, 1], Some([255, 0, 255, 0]));
        fake.push_other_family("eth0", 0x1, libc::AF_UNIX);
        fake.push_null_addr("eth1", 0x1);

        let interfaces = fake.collect(|_| 3);
        assert_eq!(interfaces.len(), 2);
        let eth0 = interfaces.iter().find(|i| i.name() == "eth0").unwrap();
        // The malformed netmask and the non-IP family contribute no addresses.
        assert_eq!(eth0.addrs().count(), 0);
        let eth1 = interfaces.iter().find(|i| i.name() == "eth1").unwrap();
        assert_eq!(eth1.addrs().count(), 0);
    }

    #[test]
    fn test_missing_netmask_uses_host_prefix() {
        let mut fake = FakeIfaddrs::new();
        fake.push_v4("eth0", 0x1, [192, 0, 2, 1], None);
        fake.push_v6(
            "eth0",
            0x1,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            None,
            0,
        );
        let interfaces = fake.collect(|_| 1);
        let addrs: Vec<IpNet> = interfaces[0].addrs().collect();
        assert_eq!(
            addrs,
            vec![
                IpNet::V4(Ipv4Net::new(Ipv4Addr::new(192, 0, 2, 1), 32).unwrap()),
                IpNet::V6 {
                    net: Ipv6Net::new("2001:db8::1".parse::<Ipv6Addr>().unwrap(), 128).unwrap(),
                    scope_id: 0,
                    flags: Ipv6AddrFlags::default(),
                },
            ]
        );
    }
}

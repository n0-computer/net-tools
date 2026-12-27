//! Contains helpers for looking up system network interfaces.
//!
//! All public types are defined here once and have the same shape on every
//! platform. The platform-specific work of enumerating interfaces, finding the
//! default route, and locating the home router lives in the submodules below,
//! each reached through the cfg-selected `platform` alias. Conversion from the
//! `netdev` crate is confined to the `netdev_impl` module.

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr},
};

pub(crate) use ipnet::{Ipv4Net, Ipv6Net};
use n0_future::time::Instant;

use crate::ip::{LocalAddresses, is_link_local};
#[cfg(any(netdev, fuchsia))]
use crate::ip::{is_private, is_private_v6};

// Each platform module provides the same three entry points, reached through
// the `platform` alias: `get_state()`, `default_route()` and `home_router()`.
// The `netdev`-capable modules share enumeration via `netdev_impl`.
#[cfg(netdev)]
mod netdev_impl;

#[cfg(bsd)]
pub(super) mod bsd;
// Also built under `cfg(test)` on Unix so the pure getifaddrs parsing tests
// run on host machines, not just on Fuchsia.
#[cfg(any(fuchsia, all(test, unix)))]
mod fuchsia;
#[cfg(illumos)]
mod illumos;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(posix_minimal)]
mod posix_minimal;
#[cfg(wasm_browser)]
mod wasm_browser;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(bsd)]
use self::bsd as platform;
#[cfg(fuchsia)]
use self::fuchsia as platform;
#[cfg(illumos)]
use self::illumos as platform;
#[cfg(any(target_os = "linux", target_os = "android"))]
use self::linux as platform;
#[cfg(posix_minimal)]
use self::posix_minimal as platform;
#[cfg(wasm_browser)]
use self::wasm_browser as platform;
#[cfg(target_os = "windows")]
use self::windows as platform;

/// The interface flag bit indicating that an interface is up.
///
/// Matches the POSIX `IFF_UP` value. On platforms that do not expose BSD-style
/// interface flags it is derived from the platform's notion of "up".
const IFF_UP: u32 = 0x1;

/// State flags for a single IPv6 address.
///
/// Hand-kept mirror of netdev's `Ipv6AddrFlags`, so the `interfaces` API is
/// identical on platforms built without `netdev` (e.g. esp-idf). All fields
/// default to `false` when the platform does not provide the information.
///
/// Flags are collected from platform-specific sources:
///
/// - **Linux/Android**: netlink `IFA_FLAGS` attribute (`IFA_F_*` from [`<linux/if_addr.h>`])
/// - **macOS/iOS/tvOS/FreeBSD/OpenBSD/NetBSD**: `SIOCGIFAFLAG_IN6` ioctl (`IN6_IFF_*`)
/// - **Windows**: `NL_DAD_STATE` and `NL_SUFFIX_ORIGIN` from `IP_ADAPTER_UNICAST_ADDRESS`
/// - **Fuchsia**: `getifaddrs` does not report address flags, so all fields are `false`
///
/// [`<linux/if_addr.h>`]: https://github.com/torvalds/linux/blob/master/include/uapi/linux/if_addr.h
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Ipv6AddrFlags {
    /// The address's preferred lifetime has expired.
    ///
    /// It stays valid for existing connections, but new connections should
    /// prefer another address.
    ///
    /// Sourced from `IFA_F_DEPRECATED` (Linux), `IN6_IFF_DEPRECATED` (BSD and
    /// macOS), or `IpDadStateDeprecated` (Windows).
    pub deprecated: bool,
    /// The address is a privacy address with a randomized interface identifier.
    ///
    /// Generated per [RFC 4941] to limit tracking, rather than derived from the
    /// interface's MAC address.
    ///
    /// Sourced from `IFA_F_TEMPORARY` (Linux), `IN6_IFF_TEMPORARY` (BSD and
    /// macOS), or `IpSuffixOriginRandom` (Windows).
    ///
    /// [RFC 4941]: https://datatracker.ietf.org/doc/html/rfc4941
    pub temporary: bool,
    /// The address is undergoing duplicate address detection.
    ///
    /// It is not yet usable: [duplicate address detection][dad] is still
    /// verifying that no other node on the link claims it.
    ///
    /// Sourced from `IFA_F_TENTATIVE` (Linux), `IN6_IFF_TENTATIVE` (BSD and
    /// macOS), or `IpDadStateTentative` (Windows).
    ///
    /// [dad]: https://datatracker.ietf.org/doc/html/rfc4862#section-5.4
    pub tentative: bool,
    /// Duplicate address detection found this address already in use.
    ///
    /// The address failed [duplicate address detection][dad]: another node on
    /// the link is already using it, so the kernel never assigned it and it
    /// cannot be used. This is the terminal counterpart to `tentative`, which
    /// marks detection still in progress.
    ///
    /// Sourced from `IFA_F_DADFAILED` (Linux), `IN6_IFF_DUPLICATED` (BSD and
    /// macOS), or `IpDadStateDuplicate` (Windows).
    ///
    /// [dad]: https://datatracker.ietf.org/doc/html/rfc4862#section-5.4
    pub duplicated: bool,
    /// The address was configured manually rather than via SLAAC.
    ///
    /// A permanent address does not expire, unlike one obtained through
    /// stateless address autoconfiguration.
    ///
    /// Sourced from `IFA_F_PERMANENT` (Linux). Not reported on BSD or Windows,
    /// where it is always `false`.
    pub permanent: bool,
}

/// An IP network on one of the machine's interfaces, either IPv4 or IPv6.
#[derive(Clone, Debug)]
pub enum IpNet {
    /// An IPv4 network.
    V4(Ipv4Net),
    /// An IPv6 network.
    V6 {
        /// The address and its network prefix.
        net: Ipv6Net,
        /// Scope ID identifying the zone of a scoped address.
        ///
        /// Holds the interface index for a link-local address, and is zero when
        /// the address is unscoped.
        scope_id: u32,
        /// Per-address state flags as reported by the OS.
        flags: Ipv6AddrFlags,
    },
}

impl PartialEq for IpNet {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (IpNet::V4(a), IpNet::V4(b)) => {
                a.addr() == b.addr()
                    && a.prefix_len() == b.prefix_len()
                    && a.netmask() == b.netmask()
            }
            (
                IpNet::V6 {
                    net: net_a,
                    scope_id: scope_id_a,
                    flags: flags_a,
                },
                IpNet::V6 {
                    net: net_b,
                    scope_id: scope_id_b,
                    flags: flags_b,
                },
            ) => {
                net_a.addr() == net_b.addr()
                    && net_a.prefix_len() == net_b.prefix_len()
                    && net_a.netmask() == net_b.netmask()
                    && scope_id_a == scope_id_b
                    && flags_a == flags_b
            }
            _ => false,
        }
    }
}
impl Eq for IpNet {}

impl IpNet {
    /// The IP address of this structure.
    pub fn addr(&self) -> IpAddr {
        match self {
            IpNet::V4(a) => IpAddr::V4(a.addr()),
            IpNet::V6 { net, .. } => IpAddr::V6(net.addr()),
        }
    }
}

/// Represents a network interface.
#[derive(Debug, Clone, derive_more::Display)]
#[display("{index}. {name} up={} addrs={addrs:?}", self.is_up())]
pub struct Interface {
    /// The interface name, such as `eth0` or `en0`.
    name: String,
    /// The OS-assigned interface index.
    index: u32,
    /// BSD-style interface flags.
    ///
    /// On platforms without real interface flags this carries only [`IFF_UP`],
    /// derived from the platform's notion of "up".
    flags: u32,
    /// The interface's hardware (MAC) address, if it has one.
    mac_addr: Option<[u8; 6]>,
    /// The IP networks assigned to the interface.
    addrs: Vec<IpNet>,
}

impl PartialEq for Interface {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index
            && self.name == other.name
            && self.flags == other.flags
            && self.mac_addr == other.mac_addr
    }
}

impl Eq for Interface {}

impl Interface {
    /// Is this interface up?
    pub fn is_up(&self) -> bool {
        self.flags & IFF_UP != 0
    }

    /// The name of the interface.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// A list of all ip addresses of this interface.
    pub fn addrs(&self) -> impl Iterator<Item = IpNet> + '_ {
        self.addrs.iter().cloned()
    }

    /// Creates a fake interface for usage in tests.
    ///
    /// This allows tests to be independent of the host interfaces.
    pub(crate) fn fake() -> Self {
        Self {
            name: String::from("wifi0"),
            index: 2,
            flags: 69699,
            mac_addr: Some([2, 3, 4, 5, 6, 7]),
            addrs: vec![IpNet::V4(
                Ipv4Net::new(Ipv4Addr::new(192, 168, 0, 189), 24).unwrap(),
            )],
        }
    }
}

/// Intended to store the state of the machine's network interfaces, routing table, and
/// other network configuration. For now it's pretty basic.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct State {
    /// Maps from an interface name to the interface.
    pub interfaces: HashMap<String, Interface>,
    /// List of machine's local IP addresses.
    pub local_addresses: LocalAddresses,

    /// Whether this machine has an IPv6 Global or Unique Local Address
    /// which might provide connectivity.
    pub have_v6: bool,

    /// Whether the machine has some non-localhost, non-link-local IPv4 address.
    pub have_v4: bool,

    /// Whether the current network interface is considered "expensive", which currently means LTE/etc
    /// instead of Wifi. This field is not populated by `State::new`.
    pub is_expensive: bool,

    /// The interface name for the machine's default route.
    ///
    /// It is not yet populated on all OSes.
    ///
    /// When set, its value is the map key into `interfaces`.
    pub default_route_interface: Option<String>,

    /// Monotonic timestamp, when an unsuspend was detected.
    pub last_unsuspend: Option<Instant>,
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ifaces: Vec<_> = self.interfaces.values().collect();
        ifaces.sort_by_key(|iface| iface.index);
        for iface in ifaces {
            write!(f, "{iface}")?;
            if let Some(ref default_if) = self.default_route_interface
                && iface.name() == default_if
            {
                write!(f, " (default)")?;
            }
            if f.alternate() {
                writeln!(f)?;
            } else {
                write!(f, "; ")?;
            }
        }
        Ok(())
    }
}

impl State {
    /// Returns the state of all the current machine's network interfaces.
    ///
    /// It does not set the returned `State::is_expensive`. The caller can populate that.
    pub async fn new() -> Self {
        platform::get_state().await
    }

    /// Creates a fake interface state for usage in tests.
    ///
    /// This allows tests to be independent of the host interfaces.
    pub fn fake() -> Self {
        let fake = Interface::fake();
        let ifname = fake.name().to_string();
        Self {
            interfaces: [(ifname.clone(), fake)].into_iter().collect(),
            local_addresses: LocalAddresses::default(),
            have_v6: true,
            have_v4: true,
            is_expensive: false,
            default_route_interface: Some(ifname),
            last_unsuspend: None,
        }
    }

    /// Is this a major change compared to the `old` one?.
    pub fn is_major_change(&self, old: &State) -> bool {
        if self.have_v6 != old.have_v6
            || self.have_v4 != old.have_v4
            || self.is_expensive != old.is_expensive
            || self.default_route_interface != old.default_route_interface
        {
            return true;
        }

        for (iname, i) in &old.interfaces {
            if !is_interesting_interface(i.name()) {
                continue;
            }
            let Some(i2) = self.interfaces.get(iname) else {
                return true;
            };
            if i != i2 || !prefixes_major_equal(i.addrs(), i2.addrs()) {
                return true;
            }
        }

        // Check for new interesting interfaces not present in old state
        for (iname, i) in &self.interfaces {
            if !is_interesting_interface(i.name()) {
                continue;
            }
            if !old.interfaces.contains_key(iname) {
                return true;
            }
        }

        false
    }
}

/// Reports whether changes to the interface named `name` are worth reacting to.
///
/// Most platforms consider every interface interesting. Apple platforms hide a
/// few virtual interfaces (AWDL, low-latency Wi-Fi, IPsec) whose churn would
/// otherwise generate spurious change events.
pub(crate) fn is_interesting_interface(name: &str) -> bool {
    #[cfg(bsd)]
    {
        let base_name = name.trim_end_matches("0123456789");
        if base_name == "llw" || base_name == "awdl" || base_name == "ipsec" {
            return false;
        }
    }
    let _ = name;
    true
}

/// The details about a default route.
#[derive(Debug, Clone)]
pub struct DefaultRouteDetails {
    /// The interface name.
    ///
    /// It's like "eth0" (Linux), "Ethernet 2" (Windows), "en0" (macOS).
    pub interface_name: String,
}

impl DefaultRouteDetails {
    /// Reads the default route from the current system and returns the details.
    pub async fn new() -> Option<Self> {
        platform::default_route().await
    }
}

/// Like `DefaultRouteDetails::new` but only returns the interface name.
pub async fn default_route_interface() -> Option<String> {
    DefaultRouteDetails::new().await.map(|v| v.interface_name)
}

/// Likely IPs of the residential router, and the ip address of the current
/// machine using it.
#[derive(Debug, Clone)]
pub struct HomeRouter {
    /// IP of the router.
    pub gateway: IpAddr,
    /// Our local IP, if known.
    pub my_ip: Option<IpAddr>,
}

impl HomeRouter {
    /// Returns the likely IP of the residential router, which will always
    /// be a private address, if found.
    /// In addition, it returns the IP address of the current machine on
    /// the LAN using that gateway.
    /// This is used as the destination for UPnP, NAT-PMP, PCP, etc queries.
    pub fn new() -> Option<Self> {
        platform::home_router()
    }
}

/// Checks whether `a` and `b` are equal after ignoring uninteresting
/// things, like link-local, loopback and multicast addresses.
fn prefixes_major_equal(a: impl Iterator<Item = IpNet>, b: impl Iterator<Item = IpNet>) -> bool {
    fn is_interesting(p: &IpNet) -> bool {
        let a = p.addr();
        !is_link_local(a) && !a.is_loopback() && !a.is_multicast()
    }

    let mut a = a.filter(is_interesting);
    let mut b = b.filter(is_interesting);

    loop {
        match (a.next(), b.next()) {
            (None, None) => return true,
            (Some(a), Some(b)) if a == b => continue,
            _ => return false,
        }
    }
}

/// Builds the machine's [`State`] from an enumerated interface list.
///
/// Shared by the `netdev` and Fuchsia backends so both compute the same local
/// addresses and connectivity flags.
#[cfg(any(netdev, fuchsia))]
async fn state_from_interfaces(ifaces: Vec<Interface>) -> State {
    let local_addresses = local_addresses(&ifaces);

    let mut interfaces = HashMap::new();
    let mut have_v6 = false;
    let mut have_v4 = false;

    for iface in ifaces {
        if iface.is_up() {
            for pfx in iface.addrs() {
                let addr = pfx.addr();
                if addr.is_loopback() {
                    continue;
                }
                have_v6 |= is_usable_v6(&addr);
                have_v4 |= is_usable_v4(&addr);
            }
        }
        interfaces.insert(iface.name().to_string(), iface);
    }

    let default_route_interface = default_route_interface().await;

    State {
        interfaces,
        local_addresses,
        have_v4,
        have_v6,
        is_expensive: false,
        default_route_interface,
        last_unsuspend: None,
    }
}

/// Builds the machine's [`LocalAddresses`] from an enumerated interface list.
///
/// If there are no regular addresses it falls back to IPv4 link-local or IPv6
/// unique-local addresses, because we know of environments where these are used
/// with NAT to provide connectivity.
#[cfg(any(netdev, fuchsia))]
fn local_addresses(ifaces: &[Interface]) -> LocalAddresses {
    const IFF_LOOPBACK: u32 = 0x8;

    let mut loopback = Vec::new();
    let mut regular4 = Vec::new();
    let mut regular6 = Vec::new();
    let mut linklocal4 = Vec::new();
    let mut ula6 = Vec::new();

    for iface in ifaces {
        if !iface.is_up() {
            // Skip down interfaces
            continue;
        }
        let ifc_is_loopback = iface.flags & IFF_LOOPBACK != 0;

        for pfx in iface.addrs() {
            let ip = pfx.addr().to_canonical();

            if ip.is_loopback() || ifc_is_loopback {
                loopback.push(ip);
            } else if is_link_local(ip) {
                if ip.is_ipv4() {
                    linklocal4.push(ip);
                }

                // We know of no cases where the IPv6 fe80:: addresses
                // are used to provide WAN connectivity. It is also very
                // common for users to have no IPv6 WAN connectivity,
                // but their OS supports IPv6 so they have an fe80::
                // address. We don't want to report all of those
                // IPv6 LL to Control.
            } else if ip.is_ipv6() && is_private(&ip) {
                // Google Cloud Run uses NAT with IPv6 Unique
                // Local Addresses to provide IPv6 connectivity.
                ula6.push(ip);
            } else if ip.is_ipv4() {
                regular4.push(ip);
            } else {
                regular6.push(ip);
            }
        }
    }

    if regular4.is_empty() && regular6.is_empty() {
        // if we have no usable IP addresses then be willing to accept
        // addresses we otherwise wouldn't, like:
        //   + 169.254.x.x (AWS Lambda uses NAT with these)
        //   + IPv6 ULA (Google Cloud Run uses these with address translation)
        regular4 = linklocal4;
        regular6 = ula6;
    }
    let mut regular = regular4;
    regular.extend(regular6);

    regular.sort();
    loopback.sort();

    LocalAddresses { loopback, regular }
}

/// Reports whether `ip` is a usable IPv4 address which should have Internet connectivity.
///
/// Globally routable and private IPv4 addresses are always usable, and link-local
/// 169.254.x.x addresses are in some environments.
#[cfg(any(netdev, fuchsia))]
fn is_usable_v4(ip: &IpAddr) -> bool {
    ip.is_ipv4() && !ip.is_loopback()
}

/// Reports whether `ip` is a usable IPv6 address which should have Internet connectivity.
///
/// Globally routable IPv6 addresses are always usable, and Unique Local Addresses
/// (fc00::/7) are in some environments used with address translation.
///
/// We consider all 2000::/3 addresses to be routable, which is the interpretation of
/// <https://www.iana.org/assignments/ipv6-unicast-address-assignments/ipv6-unicast-address-assignments.xhtml>
/// as well.  However this probably includes some addresses which should not be routed,
/// e.g. documentation addresses.  See also
/// <https://doc.rust-lang.org/std/net/struct.Ipv6Addr.html#method.is_global> for an
/// alternative implementation which is both stricter and laxer in some regards.
#[cfg(any(netdev, fuchsia))]
fn is_usable_v6(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V6(ip) => {
            // V6 Global1 2000::/3
            let mask: u16 = 0b1110_0000_0000_0000;
            let base: u16 = 0x2000;
            let segment1 = ip.segments()[0];
            if (base & mask) == (segment1 & mask) {
                return true;
            }

            is_private_v6(ip)
        }
        IpAddr::V4(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_major_change_identical() {
        let a = State::fake();
        let b = State::fake();
        assert!(!a.is_major_change(&b));
    }

    #[test]
    fn test_is_major_change_new_interface_added() {
        let old = State::fake();
        let mut new = State::fake();
        // Add a new interesting interface to new state
        let mut iface = Interface::fake();
        iface.index = 10;
        iface.name = "eth1".to_string();
        new.interfaces.insert("eth1".to_string(), iface);
        assert!(new.is_major_change(&old));
    }

    #[test]
    fn test_is_major_change_interface_removed() {
        let old = State::fake();
        let mut new = State::fake();
        new.interfaces.clear();
        assert!(new.is_major_change(&old));
    }

    #[tokio::test]
    async fn test_default_route() {
        let default_route = DefaultRouteDetails::new()
            .await
            .expect("missing default route");
        println!("default_route: {default_route:#?}");
    }

    #[tokio::test]
    #[cfg_attr(
        any(illumos, fuchsia),
        ignore = "home_router is not implemented on this platform"
    )]
    async fn test_likely_home_router() {
        let home_router = HomeRouter::new().expect("missing home router");
        println!("home router: {home_router:#?}");
    }

    #[test]
    fn test_prefixes_major_equal() {
        use std::net::Ipv4Addr;

        let a1 = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(192, 168, 0, 1), 24).unwrap());
        let a2 = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 1), 8).unwrap());
        let a3 = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 1), 16).unwrap());

        // equal lists
        assert!(prefixes_major_equal(
            vec![a1.clone(), a2.clone()].into_iter(),
            vec![a1.clone(), a2.clone()].into_iter(),
        ));

        // both empty
        assert!(prefixes_major_equal(std::iter::empty(), std::iter::empty(),));

        // different prefixes
        assert!(!prefixes_major_equal(
            vec![a1.clone()].into_iter(),
            vec![a2.clone()].into_iter(),
        ));

        // a has extra prefix
        assert!(!prefixes_major_equal(
            vec![a1.clone(), a2.clone(), a3.clone()].into_iter(),
            vec![a1.clone(), a2.clone()].into_iter(),
        ));

        // b has extra prefix
        assert!(!prefixes_major_equal(
            vec![a1.clone(), a2.clone()].into_iter(),
            vec![a1.clone(), a2.clone(), a3.clone()].into_iter(),
        ));
    }

    #[cfg(any(netdev, fuchsia))]
    #[test]
    fn test_is_usable_v6() {
        use std::net::Ipv6Addr;

        let loopback = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0x1);
        assert!(!is_usable_v6(&loopback.into()));

        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0xcbc9, 0x6aff, 0x5b07, 0x4a9e);
        assert!(!is_usable_v6(&link_local.into()));

        let relay_use1 = Ipv6Addr::new(0x2a01, 0x4ff, 0xf0, 0xc4a1, 0, 0, 0, 0x1);
        assert!(is_usable_v6(&relay_use1.into()));

        let random_2603 = Ipv6Addr::new(0x2603, 0x3ff, 0xf1, 0xc3aa, 0x1, 0x2, 0x3, 0x1);
        assert!(is_usable_v6(&random_2603.into()));
    }
}

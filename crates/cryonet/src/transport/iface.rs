//! Take a kernel snapshot before opening any underlay sockets. In particular,
//! names are only interpreted by the operator's explicit glob overrides.
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    net::IpAddr,
    time::Duration,
};

use anyhow::{Result, bail, ensure};
use cryonet_cert::IpNet;
use netlink_packet_core::{
    NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::{
    RouteNetlinkMessage as Message,
    address::{AddressAttribute, AddressHeaderFlags},
    link::{LinkAttribute, LinkFlags, LinkInfo, LinkLayerType, LinkMessage},
    route::{RouteAttribute, RouteHeader},
    rule::{RuleAttribute, RuleFlags},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use tokio::{io::unix::AsyncFd, task::JoinHandle};
use tracing::warn;

use super::TransportConfig;

type Interfaces = BTreeSet<(u32, String, IpAddr)>;

fn dump(request: Message) -> Result<Vec<Message>> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    let mut packet = NetlinkMessage::from(request);
    packet.header.flags = NLM_F_DUMP | NLM_F_REQUEST;
    packet.finalize();
    let mut bytes = vec![0; packet.buffer_len()];
    packet.serialize(&mut bytes);
    socket.send(&bytes, 0)?;

    let mut messages = Vec::new();
    loop {
        let (data, _) = socket.recv_from_full()?;
        let mut remaining = data.as_slice();
        while !remaining.is_empty() {
            let message = NetlinkMessage::<Message>::deserialize(remaining)?;
            ensure!(
                message.header.flags & NLM_F_DUMP_INTR == 0,
                "interrupted netlink dump"
            );
            match message.payload {
                NetlinkPayload::InnerMessage(item) => messages.push(item),
                NetlinkPayload::Done(_) => return Ok(messages),
                NetlinkPayload::Error(err) => bail!("netlink dump failed: {err}"),
                _ => {}
            }
            remaining = &remaining[(message.header.length as usize).next_multiple_of(4)..];
        }
    }
}

/// Include the main table and lookup tables reached by matching fwmark rules.
fn gateway_interfaces(mark: Option<u32>) -> Result<HashSet<u32>> {
    let mut tables = Vec::new();
    if let Some(mark) = mark {
        for message in dump(Message::GetRule(Default::default()))? {
            let Message::NewRule(rule) = message else {
                continue;
            };
            let mut table = u32::from(rule.header.table);
            let mut expected = None;
            let mut mask = u32::MAX;
            for attr in rule.attributes {
                match attr {
                    RuleAttribute::FwMark(value) => expected = Some(value),
                    RuleAttribute::FwMask(value) => mask = value,
                    RuleAttribute::Table(value) => table = value,
                    _ => {}
                }
            }
            if let Some(expected) = expected
                && ((mark & mask == expected & mask)
                    != rule.header.flags.contains(RuleFlags::Invert))
            {
                tables.push((rule.header.family, table));
            }
        }
    }

    let mut result = HashSet::new();
    let has_gateway = |attrs: &[RouteAttribute]| {
        attrs
            .iter()
            .any(|a| matches!(a, RouteAttribute::Gateway(_)))
    };
    for message in dump(Message::GetRoute(Default::default()))? {
        let Message::NewRoute(route) = message else {
            continue;
        };
        let mut table = u32::from(route.header.table);
        let mut output = None;
        for attr in &route.attributes {
            match attr {
                RouteAttribute::Table(id) => table = *id,
                RouteAttribute::Oif(id) => output = Some(*id),
                _ => {}
            }
        }
        if table != u32::from(RouteHeader::RT_TABLE_MAIN)
            && !tables.contains(&(route.header.address_family, table))
        {
            continue;
        }
        if has_gateway(&route.attributes) {
            result.extend(output);
        }
        for attr in &route.attributes {
            if let RouteAttribute::MultiPath(hops) = attr {
                result.extend(
                    hops.iter()
                        .filter(|hop| has_gateway(&hop.attributes))
                        .map(|hop| hop.interface_index),
                );
            }
        }
    }
    Ok(result)
}

fn eligible_link(
    link: &LinkMessage,
    config: &TransportConfig,
    gateways: &HashSet<u32>,
) -> Option<String> {
    if !link
        .header
        .flags
        .contains(LinkFlags::Up | LinkFlags::Running)
        || (!config.include_loopback && link.header.flags.contains(LinkFlags::Loopback))
        || config
            .managed_tuns
            .read()
            .unwrap()
            .contains(&link.header.index)
    {
        return None;
    }
    let mut name = None;
    for attr in &link.attributes {
        match attr {
            LinkAttribute::IfName(value) => name = Some(value),
            LinkAttribute::Controller(_) => return None,
            LinkAttribute::LinkInfo(info) => {
                for item in info {
                    let LinkInfo::Kind(kind) = item else { continue };
                    match kind.to_string().as_str() {
                        "tun" | "wireguard" | "dummy" | "sit" | "ipip" | "gre" | "gretap"
                        | "erspan" | "vti" | "vti6" | "xfrm" | "ifb" | "ip6tnl" | "ip6gre"
                        | "ip6gretap" | "ip6erspan" | "vxlan" | "geneve" => return None,
                        "bridge" if !gateways.contains(&link.header.index) => return None,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    let name = name?;
    if link.header.link_layer_type == LinkLayerType::None
        && !std::path::Path::new("/sys/class/net")
            .join(name)
            .join("device")
            .exists()
    {
        return None;
    }
    let matches = |glob: &String| glob_matches(glob, name);
    ((config.underlay_interfaces.is_empty() || config.underlay_interfaces.iter().any(matches))
        && !config.exclude_interfaces.iter().any(matches))
    .then(|| name.clone())
}

pub(super) fn allowed_ip(ip: IpAddr, cfg: &TransportConfig) -> bool {
    eligible_ip(ip, cfg)
        && !cfg
            .local_routes
            .borrow()
            .iter()
            .any(|route| route.contains(&ip))
}

fn eligible_ip(ip: IpAddr, cfg: &TransportConfig) -> bool {
    if ip.is_multicast()
        || ip.is_unspecified()
        || (ip.is_loopback() && !cfg.include_loopback)
        || cfg.networks.iter().any(|net| net.contains(&ip))
    {
        return false;
    }
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_broadcast()
                && !ip.is_link_local()
                && !matches!(ip.octets(), [198, 18 | 19, _, _])
        }
        IpAddr::V6(ip) => !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none(),
    }
}

pub(super) fn local_interfaces(config: &TransportConfig) -> Result<Interfaces> {
    Ok(underlay(
        &interface_addresses(config)?,
        &config.local_routes.borrow(),
    ))
}

fn underlay(addresses: &Interfaces, local_routes: &[IpNet]) -> Interfaces {
    addresses
        .iter()
        .filter(|(_, _, ip)| !local_routes.iter().any(|route| route.contains(ip)))
        .cloned()
        .collect()
}

fn interface_addresses(config: &TransportConfig) -> Result<Interfaces> {
    let links = dump(Message::GetLink(Default::default()))?;
    let gateways = gateway_interfaces(config.fwmark)?;
    let mut names = BTreeMap::new();
    for message in links {
        if let Message::NewLink(link) = message
            && let Some(name) = eligible_link(&link, config, &gateways)
        {
            names.insert(link.header.index, name);
        }
    }
    let mut result = BTreeSet::new();
    for message in dump(Message::GetAddress(Default::default()))? {
        let Message::NewAddress(address) = message else {
            continue;
        };
        let Some(name) = names.get(&address.header.index) else {
            continue;
        };
        if address
            .header
            .flags
            .intersects(AddressHeaderFlags::Tentative | AddressHeaderFlags::Dadfailed)
        {
            continue;
        }
        // On point-to-point links IFA_ADDRESS can denote the peer.
        let mut ip = None;
        for attr in address.attributes {
            match attr {
                AddressAttribute::Local(local) => {
                    ip = Some(local);
                    break;
                }
                AddressAttribute::Address(addr) => ip = Some(addr),
                _ => {}
            }
        }
        if let Some(ip) = ip
            && eligible_ip(ip, config)
        {
            result.insert((address.header.index, name.clone(), ip));
        }
    }
    Ok(result)
}

async fn changed(socket: &AsyncFd<Socket>) -> std::io::Result<()> {
    loop {
        let mut ready = socket.readable().await?;
        if let Ok(result) = ready.try_io(|fd| fd.get_ref().recv_from_full()) {
            return result.map(|_| ());
        }
    }
}

async fn netlink_changed(socket: &AsyncFd<Socket>) {
    if let Err(err) = changed(socket).await {
        warn!("Underlay event receive failed, resynchronizing: {err}");
    }
    while let Ok(Ok(())) = tokio::time::timeout(Duration::from_millis(500), changed(socket)).await {
    }
}

pub(crate) fn monitor_underlay(
    mut config: TransportConfig,
    network_changed: impl Fn() + Send + 'static,
) -> Result<JoinHandle<()>> {
    let groups = libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR;
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind(&SocketAddr::new(0, groups as u32))?;
    socket.set_non_blocking(true)?;
    // SAFETY: Socket owns a stable descriptor until AsyncFd drops it.
    let socket = unsafe { AsyncFd::register(socket)? };
    let mut addresses = interface_addresses(&config)?;
    let mut previous = underlay(&addresses, &config.local_routes.borrow());
    Ok(tokio::spawn(async move {
        // Reapply certificate changes immediately without restarting the
        // debounce window or losing an already received netlink event.
        let mut netlink = std::pin::pin!(netlink_changed(&socket));
        loop {
            tokio::select! {
                Ok(()) = config.local_routes.changed() => {}
                () = &mut netlink => {
                    netlink.set(netlink_changed(&socket));
                    match interface_addresses(&config) {
                        Ok(next) => addresses = next,
                        Err(err) => warn!("Underlay rescan failed: {err:#}"),
                    }
                }
            }
            let next = underlay(&addresses, &config.local_routes.borrow_and_update());
            if previous != next {
                previous = next;
                network_changed();
            }
        }
    }))
}

fn glob_matches(pattern: &str, value: &str) -> bool {
    let (Ok(pattern), Ok(value)) = (
        std::ffi::CString::new(pattern),
        std::ffi::CString::new(value),
    ) else {
        return false;
    };
    // SAFETY: both strings are NUL-terminated and live for the duration of fnmatch.
    unsafe { libc::fnmatch(pattern.as_ptr(), value.as_ptr(), 0) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_route::link::InfoKind;

    #[tokio::test(start_paused = true)]
    async fn reload_notifies_only_when_the_usable_underlay_changes() -> Result<()> {
        let mut config = crate::transport::loopback_config();
        let (reload, local_routes) = tokio::sync::watch::channel(vec![]);
        config.local_routes = local_routes;
        let (tx, mut changes) = tokio::sync::mpsc::unbounded_channel();
        let monitor = monitor_underlay(config, move || tx.send(()).unwrap())?;
        let unrelated = "192.0.2.0/24".parse()?;
        let host = "127.0.0.0/8".parse()?;
        for (routes, changed) in [
            (vec![unrelated], false),
            (vec![host], true),
            (vec![host], false),
            (vec![], true),
        ] {
            reload.send_replace(routes);
            let event = tokio::time::timeout(Duration::from_millis(1), changes.recv()).await;
            assert_eq!(event.is_ok(), changed);
        }
        monitor.abort();
        Ok(())
    }

    #[test]
    fn driver_and_gateway_determine_eligibility_independent_of_name() {
        let cfg = TransportConfig::default();
        let link = |kind| {
            let mut link = LinkMessage::default();
            link.header.flags = LinkFlags::Up | LinkFlags::Running;
            link.header.index = 7;
            link.attributes = vec![
                LinkAttribute::IfName("user-named".into()),
                LinkAttribute::LinkInfo(vec![LinkInfo::Kind(kind)]),
            ];
            link
        };
        let gateways = HashSet::from([7]);
        assert!(eligible_link(&link(InfoKind::Tun), &cfg, &gateways).is_none());
        assert!(eligible_link(&link(InfoKind::Bridge), &cfg, &HashSet::new()).is_none());
        assert!(eligible_link(&link(InfoKind::Bridge), &cfg, &gateways).is_some());
        let mut pair = link(InfoKind::Veth);
        assert!(eligible_link(&pair, &cfg, &HashSet::new()).is_some());
        pair.attributes.push(LinkAttribute::Controller(1));
        assert!(eligible_link(&pair, &cfg, &gateways).is_none());
    }

    #[test]
    fn mesh_addresses_and_reserved_candidates_never_enter_the_underlay() {
        let (reload, local_routes) = tokio::sync::watch::channel(vec![
            "192.0.2.0/24".parse().unwrap(),
            "fd01::/64".parse().unwrap(),
        ]);
        let cfg = TransportConfig {
            networks: [
                "10.122.133.0/24".parse().unwrap(),
                "fd02::/64".parse().unwrap(),
            ]
            .into(),
            local_routes,
            ..TransportConfig::default()
        };
        for ip in [
            "10.122.133.1",
            "fd01::1",
            "fd02::2",
            "192.0.2.5",
            "198.18.1.1",
            "198.19.255.255",
            "127.0.0.1",
            "fe80::1",
            "::ffff:192.0.2.1",
            "ff02::1:6",
        ] {
            assert!(!allowed_ip(ip.parse().unwrap(), &cfg), "{ip}");
        }
        let monitor = cfg.clone();
        let replacement = "10.122.134.1".parse().unwrap();
        assert!(allowed_ip(replacement, &cfg));
        reload.send_replace(vec!["10.122.134.0/24".parse().unwrap()]);
        assert!(!allowed_ip(replacement, &monitor));
        assert!(allowed_ip("192.0.2.5".parse().unwrap(), &cfg));
    }
}

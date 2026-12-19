mod cert;

use std::{
    collections::HashMap,
    env::var,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use clap::Parser;
use clap_num::maybe_hex;
use cryonet_cert::format_node_id;
use cryonet_uapi::{
    ConnState, CryonetUapi, DaemonInfo, FullMeshStatus, IgpRoute, IgpStatus, LinkInfo, NodeId,
    NodeInfo, NodeName, ServerInfo, Stats, transport,
};

fn format_state(state: ConnState) -> &'static str {
    match state {
        ConnState::Connecting => "connecting",
        ConnState::Connected => "connected",
        ConnState::Closed => "closed",
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    for unit in UNITS {
        if value < 1024.0 {
            return format!("{value:.2} {unit}");
        }
        value /= 1024.0;
    }
    format!("{value:.2} PiB")
}

fn format_ms(ms: i64) -> String {
    let (sign, ms) = if ms < 0 {
        ("-", ms.unsigned_abs())
    } else {
        ("", ms as u64)
    };
    let body = if ms < 1_000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1_000.0)
    } else if ms < 3_600_000 {
        let secs = ms / 1_000;
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        let secs = ms / 1_000;
        format!("{}h{:02}m", secs / 3_600, (secs % 3_600) / 60)
    };
    format!("{sign}{body}")
}

fn format_metric(metric: u32) -> String {
    if metric == u32::MAX {
        "inf".to_owned()
    } else {
        metric.to_string()
    }
}

fn format_cost(cost: u32) -> String {
    if cost == u32::MAX {
        "unknown".to_owned()
    } else {
        cost.to_string()
    }
}

fn node_label(names: &HashMap<NodeId, String>, node: NodeId) -> String {
    let id = format_node_id(node);
    match names.get(&node) {
        Some(name) if !name.is_empty() => format!("{name} ({id})"),
        _ => id,
    }
}

fn send_request(path: &Path, request: &CryonetUapi) -> io::Result<CryonetUapi> {
    let timeout = match request {
        CryonetUapi::Ping(_) => Duration::from_secs(65),
        _ => Duration::from_secs(10),
    };
    match transport::request(path, request, timeout) {
        Ok(CryonetUapi::Error(message)) => Err(io::Error::other(message)),
        Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
            Err(io::Error::new(
                ErrorKind::TimedOut,
                "timed out waiting for a response from the daemon",
            ))
        }
        result => result,
    }
}

// Names are optional labels. If lookup fails, show the result with node IDs.
fn fetch_names(path: &Path) -> HashMap<NodeId, String> {
    match send_request(path, &CryonetUapi::GetNodeNames) {
        Ok(CryonetUapi::GetNodeNamesResponse(entries)) => entries
            .into_iter()
            .map(|NodeName(id, name)| (id, name))
            .collect(),
        _ => HashMap::new(),
    }
}

fn table(headers: &[&str], rows: &[Vec<String>]) {
    let widths = headers
        .iter()
        .enumerate()
        .map(|(i, header)| {
            rows.iter()
                .map(|row| row[i].chars().count())
                .chain(std::iter::once(header.len()))
                .max()
                .unwrap_or(0)
        })
        .collect::<Vec<_>>();
    let render = |cells: &[String]| {
        let mut line = String::from("  ");
        for (i, cell) in cells.iter().enumerate() {
            if i > 0 {
                line.push_str("  ");
            }
            line.push_str(cell);
            if i + 1 < cells.len() {
                for _ in 0..widths[i].saturating_sub(cell.chars().count()) {
                    line.push(' ');
                }
            }
        }
        line
    };
    let header_cells = headers
        .iter()
        .map(|header| header.to_uppercase())
        .collect::<Vec<_>>();
    println!("{}", render(&header_cells));
    for row in rows {
        println!("{}", render(row));
    }
}

fn kv(label: &str, value: impl std::fmt::Display) {
    println!("  {label:<12} {value}");
}

fn join_or_dash(values: &[String]) -> String {
    if values.is_empty() {
        "-".to_owned()
    } else {
        values.join(", ")
    }
}

fn print_links(mut links: Vec<LinkInfo>, names: &HashMap<NodeId, String>) {
    links.sort_by_key(|link| link.node);
    println!("LINKS ({})", links.len());
    if links.is_empty() {
        println!("  (none)");
        return;
    }
    let rows = links
        .iter()
        .map(|link| {
            vec![
                node_label(names, link.node),
                if link.alive { "up" } else { "down" }.to_owned(),
                if link.last_recv_ms < 0 {
                    "-".to_owned()
                } else {
                    format_ms(link.last_recv_ms)
                },
                format_ms(link.idle_timeout_ms),
            ]
        })
        .collect::<Vec<_>>();
    table(&["NODE", "STATUS", "LAST RX", "IDLE"], &rows);
}

fn print_routes(hash_map: HashMap<NodeId, NodeId>, names: &HashMap<NodeId, String>) {
    let mut routes: Vec<_> = hash_map.into_iter().collect();
    routes.sort_by_key(|(dst, _)| *dst);
    println!("ROUTES ({})", routes.len());
    if routes.is_empty() {
        println!("  (none)");
        return;
    }
    let rows = routes
        .iter()
        .map(|(dst, next_hop)| vec![node_label(names, *dst), node_label(names, *next_hop)])
        .collect::<Vec<_>>();
    table(&["DST", "NEXT HOP"], &rows);
}

fn print_igp_routes(mut igp_routes: Vec<IgpRoute>, names: &HashMap<NodeId, String>) {
    igp_routes.sort_by_key(|route| (route.dst, route.from));
    println!("IGP ROUTES ({})", igp_routes.len());
    if igp_routes.is_empty() {
        println!("  (none)");
        return;
    }
    let rows = igp_routes
        .iter()
        .map(|route| {
            vec![
                node_label(names, route.dst),
                node_label(names, route.from),
                route.seq.to_string(),
                format_metric(route.metric),
                format_metric(route.computed_metric),
                if route.selected { "yes" } else { "no" }.to_owned(),
                format_ms(route.timeout_remaining_ms),
            ]
        })
        .collect::<Vec<_>>();
    table(
        &[
            "DST", "FROM", "SEQ", "METRIC", "COMPUTED", "SELECTED", "EXPIRES",
        ],
        &rows,
    );
}

fn print_igp_status(status: IgpStatus, names: &HashMap<NodeId, String>) {
    println!("IGP STATUS");
    kv("SELF SEQ", status.self_seq);
    kv(
        "TIMERS",
        format!(
            "hello {} · dump {} · gc {} · route {} · source {} · request {}",
            format_ms(status.hello_interval_ms as i64),
            format_ms(status.dump_interval_ms as i64),
            format_ms(status.gc_interval_ms as i64),
            format_ms(status.route_timeout_ms as i64),
            format_ms(status.source_timeout_ms as i64),
            format_ms(status.seqno_request_timeout_ms as i64),
        ),
    );
    kv(
        "PARAMETERS",
        format!(
            "diameter {} · update threshold {} · dump batch {}",
            status.diameter, status.update_threshold, status.dump_batch_size
        ),
    );
    println!();
    println!("NEIGHBORS ({})", status.neighbors.len());
    if status.neighbors.is_empty() {
        println!("  (none)");
    } else {
        let rows = status
            .neighbors
            .iter()
            .map(|neighbor| {
                vec![
                    node_label(names, neighbor.node),
                    format_cost(neighbor.cost),
                    format_ms(neighbor.last_hello_ms),
                ]
            })
            .collect::<Vec<_>>();
        table(&["NODE", "COST", "LAST HELLO"], &rows);
    }
    println!();
    println!("FEASIBILITY DISTANCES ({})", status.sources.len());
    if status.sources.is_empty() {
        println!("  (none)");
    } else {
        let rows = status
            .sources
            .iter()
            .map(|source| {
                vec![
                    node_label(names, source.dst),
                    source.seq.to_string(),
                    format_metric(source.metric),
                    format_ms(source.expires_in_ms),
                ]
            })
            .collect::<Vec<_>>();
        table(&["DST", "SEQ", "METRIC", "EXPIRES"], &rows);
    }
    println!();
    println!("PENDING SEQNO REQUESTS ({})", status.requests.len());
    if status.requests.is_empty() {
        println!("  (none)");
    } else {
        let rows = status
            .requests
            .iter()
            .map(|request| {
                vec![
                    node_label(names, request.dst),
                    request.seq.to_string(),
                    request.retries.to_string(),
                    format_ms(request.expires_in_ms),
                ]
            })
            .collect::<Vec<_>>();
        table(&["DST", "SEQ", "RETRIES", "EXPIRES"], &rows);
    }
}

fn print_full_mesh_peers(status: FullMeshStatus, names: &HashMap<NodeId, String>) {
    println!(
        "FULL MESH PEERS ({}, session 0x{:X})",
        status.peers.len(),
        status.session
    );
    println!(
        "Echo {}ms, large probe {}ms, slow window {}",
        status.echo_interval_ms, status.large_probe_interval_ms, status.slow_window_len
    );
    if status.peers.is_empty() {
        println!("  (none)");
    } else {
        let rows = status
            .peers
            .iter()
            .map(|peer| {
                let label = if peer.peer_name.is_empty() {
                    peer.peer_id_hex.clone()
                } else {
                    format!("{} ({})", peer.peer_name, peer.peer_id_hex)
                };
                let age =
                    |ms: Option<u64>| ms.map_or_else(|| "-".to_owned(), |ms| format_ms(ms as i64));
                let mtu = match peer.pmtu {
                    Some(path) => format!("{path} {}", peer.mtu_state),
                    None => peer.mtu_state.to_string(),
                };
                let milliseconds = |value: Option<f64>| {
                    value.map_or_else(|| "-".to_owned(), |number| format!("{number:.1}"))
                };
                let loss = |value: Option<u32>| {
                    value.map_or_else(|| "-".to_owned(), |number| number.to_string())
                };
                vec![
                    label,
                    peer.interface.as_deref().unwrap_or("-").to_owned(),
                    format!("{:#x}", peer.cert_capabilities),
                    if peer.initiator {
                        "initiator"
                    } else {
                        "responder"
                    }
                    .to_owned(),
                    format_state(peer.state).to_owned(),
                    mtu,
                    format!("{}/{}", peer.local_path_gen, peer.remote_path_gen),
                    peer.key_epoch.to_string(),
                    peer.roamed_count.to_string(),
                    format!(
                        "{}/{}",
                        milliseconds(peer.rtt_ms),
                        milliseconds(peer.rtt_var_ms)
                    ),
                    format!("{}/{}", loss(peer.tx_loss_ppm), loss(peer.rx_loss_ppm)),
                    peer.sample_seq.to_string(),
                    peer.baseline_ready.to_string(),
                    peer.spoofed_packets_dropped.to_string(),
                    if peer.sample_seq == 0 {
                        "-".to_owned()
                    } else {
                        format!("{}ms", peer.last_sample_age_ms)
                    },
                    peer.cert_not_after_unix_secs
                        .map_or("-".to_owned(), |timestamp| timestamp.to_string()),
                    format_bytes(peer.sent),
                    format_bytes(peer.received),
                    age(peer.last_recv_ms),
                    age(peer.last_rekey_ms),
                    peer.selected_candidate
                        .map_or_else(|| "-".to_owned(), |addr| addr.to_string()),
                ]
            })
            .collect::<Vec<_>>();
        table(
            &[
                "NODE",
                "IFACE",
                "CERT CAPS",
                "HANDSHAKE",
                "STATE",
                "MTU",
                "PATH GEN L/R",
                "KEY EPOCH",
                "ROAMS",
                "RTT/VAR MS",
                "LOSS TX/RX PPM",
                "SAMPLE SEQ",
                "BASELINE READY",
                "SPOOF DROPS",
                "SAMPLE AGE",
                "CERT EXPIRES UTC SEC",
                "TX",
                "RX",
                "LAST RX",
                "REKEY",
                "CANDIDATE",
            ],
            &rows,
        );
    }
    if !status.pending.is_empty() {
        println!();
        println!("PENDING ({})", status.pending.len());
        let rows = status
            .pending
            .iter()
            .map(|pending| {
                vec![
                    node_label(names, pending.node),
                    format_ms(pending.retry_in_ms),
                    format_ms(pending.backoff_ms as i64),
                ]
            })
            .collect::<Vec<_>>();
        table(&["NODE", "RETRY IN", "BACKOFF"], &rows);
    }
}

fn print_nodes(nodes: Vec<NodeInfo>) {
    println!("NODES ({})", nodes.len());
    if nodes.is_empty() {
        println!("  (none)");
        return;
    }
    let rows = nodes
        .into_iter()
        .map(|node| {
            vec![
                format_node_id(node.id),
                if node.name.is_empty() {
                    "—".to_owned()
                } else {
                    node.name
                },
                if node.last_seen_ms < 0 {
                    "—".to_owned()
                } else {
                    format_ms(node.last_seen_ms)
                },
                if node.routes.is_empty() {
                    "—".to_owned()
                } else {
                    node.routes.join(", ")
                },
            ]
        })
        .collect::<Vec<_>>();
    table(&["NODE ID", "NAME", "LAST RX", "ROUTES"], &rows);
}

fn print_servers(servers: Vec<ServerInfo>, names: &HashMap<NodeId, String>) {
    println!("SERVERS ({})", servers.len());
    if servers.is_empty() {
        println!("  (none)");
        return;
    }
    let rows = servers
        .iter()
        .map(|server| {
            let state = if server.connecting {
                "connecting"
            } else if server.connected {
                "connected"
            } else if server.node.is_some() {
                "resolved"
            } else {
                "pending"
            };
            vec![
                server.url.clone(),
                server
                    .node
                    .map_or_else(|| "-".to_owned(), |node| node_label(names, node)),
                state.to_owned(),
            ]
        })
        .collect::<Vec<_>>();
    table(&["URL", "NODE", "STATE"], &rows);
}

fn print_info(info: DaemonInfo) {
    println!("CRYONET {}", info.version);
    let id = format_node_id(info.id);
    let node = if info.name.is_empty() {
        id
    } else {
        format!("{} ({id})", info.name)
    };
    kv("UAPI", info.uapi_version);
    kv("NODE", node);
    kv(
        "CERT EXPIRY",
        format!("{} (Unix seconds)", info.cert_not_after_unix_secs),
    );
    kv(
        "CA EXPIRY",
        format!(
            "{} (earliest, Unix seconds)",
            info.ca_earliest_not_after_unix_secs
        ),
    );
    kv("UPTIME", format_ms(info.uptime_ms as i64));
    kv("INTERFACE", info.interface);
    kv(
        "MTU",
        if info.mtu == 0 {
            "auto".to_owned()
        } else {
            info.mtu.to_string()
        },
    );
    kv(
        "LISTEN",
        if info.listen.is_empty() {
            "off"
        } else {
            &info.listen
        },
    );
    kv("PMTU", if info.pmtu { "on" } else { "off" });
    kv("CONTROL", info.ctl_path);
    kv("LOCAL ROUTES", join_or_dash(&info.local_routes));
    kv("STUN SERVERS", join_or_dash(&info.stun_servers));
    kv("FILTERS", join_or_dash(&info.candidate_filter_prefixes));
}

fn print_stats(stats: Stats) {
    println!("STATS (uptime {})", format_ms(stats.uptime_ms as i64));
    let mesh = &stats.mesh;
    kv(
        "MESH",
        format!(
            "links {} · routes {} · rx {} · tx {} · forwarded {}",
            mesh.links, mesh.routes, mesh.received, mesh.sent, mesh.forwarded
        ),
    );
    kv(
        "DROPS",
        format!(
            "ttl {} · duplicate {} · unreachable {} · dispatch full {}",
            mesh.dropped_ttl,
            mesh.dropped_duplicate,
            mesh.dropped_unreachable,
            mesh.dropped_dispatch_full
        ),
    );
    kv(
        "RELIABLE",
        format!(
            "pending {} · retries {} · given up {} · acked {}",
            mesh.reliable_pending,
            mesh.reliable_retries,
            mesh.reliable_given_up,
            mesh.reliable_acked
        ),
    );
    let igp = &stats.igp;
    kv(
        "IGP",
        format!(
            "routes {} · selected {} · neighbors {} · sources {} · requests {}",
            igp.routes, igp.selected, igp.neighbors, igp.sources, igp.requests
        ),
    );
    kv(
        "IGP TX",
        format!(
            "hello {} · update {} · route request {} · seqno request {}",
            igp.hellos_sent, igp.updates_sent, igp.route_requests, igp.seqno_requests
        ),
    );
    kv(
        "IGP RX",
        format!(
            "hello {} · update {}",
            igp.hellos_received, igp.updates_received
        ),
    );
    let fullmesh = &stats.fullmesh;
    kv(
        "FULL MESH",
        format!(
            "peers {} · connected {} · connecting {} · pending {} · tx {} · rx {}",
            fullmesh.peers,
            fullmesh.connected,
            fullmesh.connecting,
            fullmesh.pending,
            format_bytes(fullmesh.sent),
            format_bytes(fullmesh.received)
        ),
    );
}

#[derive(Debug, Parser)]
struct Args {
    /// Path to the Cryonet control socket.
    #[arg(short, long, env, value_name = "FILE")]
    ctl_path: Option<PathBuf>,
    #[clap(subcommand)]
    subcommand: Subcommand,
}

#[derive(Debug, Parser)]
enum Subcommand {
    #[clap(alias = "l")]
    Links,
    #[clap(alias = "r")]
    Routes,
    #[clap(alias = "ir")]
    IgpRoutes,
    #[clap(alias = "is")]
    IgpStatus,
    #[clap(alias = "fmp")]
    FullMeshPeers,
    #[clap(alias = "i")]
    Info,
    #[clap(alias = "s")]
    Stats,
    #[clap(alias = "n")]
    Nodes,
    #[clap(alias = "sv")]
    Servers,
    Ping {
        #[clap(value_parser = parse_node_id)]
        node_id: NodeId,
    },
    #[command(subcommand)]
    Cert(cert::Command),
}

fn parse_node_id(value: &str) -> Result<NodeId, String> {
    if value.len() == 16 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        u64::from_str_radix(value, 16).map_err(|error| error.to_string())
    } else {
        maybe_hex::<NodeId>(value)
    }
}

fn initial_request(
    explicit: Option<PathBuf>,
    request: &CryonetUapi,
) -> Result<(PathBuf, CryonetUapi)> {
    if let Some(path) = explicit {
        let response = send_request(&path, request)
            .with_context(|| format!("querying Cryonet control socket {}", path.display()))?;
        return Ok((path, response));
    }
    let mut candidates = vec![PathBuf::from("/run/cryonet/cryonet.ctl")];
    if let Ok(dir) = var("XDG_RUNTIME_DIR") {
        candidates.push(PathBuf::from(dir).join("cryonet").join("cryonet.ctl"));
    }
    // A private system socket can coexist with a per-user daemon.
    let mut denied = None;
    for path in &candidates {
        match send_request(path, request) {
            Ok(response) => return Ok((path.clone(), response)),
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                denied.get_or_insert((path, e));
            }
            Err(e) => return Err(e.into()),
        }
    }
    if let Some((path, e)) = denied {
        return Err(e)
            .with_context(|| format!("accessing Cryonet control socket {}", path.display()));
    }
    bail!(
        "no Cryonet control socket found, tried: {}",
        candidates
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn main() -> Result<()> {
    let args = Args::parse();
    let request = match args.subcommand {
        Subcommand::Cert(command) => return cert::run(command),
        Subcommand::Links => CryonetUapi::GetLinks,
        Subcommand::Routes => CryonetUapi::GetRoutes,
        Subcommand::IgpRoutes => CryonetUapi::GetIgpRoutes,
        Subcommand::IgpStatus => CryonetUapi::GetIgpStatus,
        Subcommand::FullMeshPeers => CryonetUapi::GetFullMeshPeers,
        Subcommand::Info => CryonetUapi::GetInfo,
        Subcommand::Stats => CryonetUapi::GetStats,
        Subcommand::Nodes => CryonetUapi::GetNodes { after: None },
        Subcommand::Servers => CryonetUapi::GetServers,
        Subcommand::Ping { node_id } => CryonetUapi::Ping(node_id),
    };
    let time = Instant::now();
    let (ctl_path, response) = initial_request(args.ctl_path, &request)?;
    match response {
        CryonetUapi::GetLinksResponse(links) => print_links(links, &fetch_names(&ctl_path)),
        CryonetUapi::GetRoutesResponse(routes) => print_routes(routes, &fetch_names(&ctl_path)),
        CryonetUapi::GetIgpRoutesResponse(routes) => {
            print_igp_routes(routes, &fetch_names(&ctl_path))
        }
        CryonetUapi::GetIgpStatusResponse(status) => {
            print_igp_status(status, &fetch_names(&ctl_path))
        }
        CryonetUapi::GetFullMeshPeersResponse(status) => {
            let names = if status.pending.is_empty() {
                HashMap::new()
            } else {
                fetch_names(&ctl_path)
            };
            print_full_mesh_peers(status, &names);
        }
        CryonetUapi::GetNodesResponse(first) => {
            let mut nodes = first.nodes;
            let mut cursor = first.next;
            while let Some(after) = cursor {
                let request = CryonetUapi::GetNodes { after: Some(after) };
                let CryonetUapi::GetNodesResponse(page) = send_request(&ctl_path, &request)? else {
                    bail!("expected another page of nodes");
                };
                nodes.extend(page.nodes);
                cursor = page.next;
            }
            print_nodes(nodes);
        }
        CryonetUapi::GetServersResponse(servers) => print_servers(servers, &fetch_names(&ctl_path)),
        CryonetUapi::GetInfoResponse(info) => print_info(info),
        CryonetUapi::GetStatsResponse(stats) => print_stats(stats),
        CryonetUapi::Pong => {
            println!("PONG  {} ms", time.elapsed().as_millis());
        }
        _ => println!("Unexpected response: {response:?}"),
    }

    Ok(())
}

use std::{
    collections::{HashMap, HashSet},
    io::IsTerminal,
    string::String as BindPattern,
};

use clap::Parser;
use ddns::{
    DHTTP_MDNS_SERVICE_DOMAIN,
    core::parser::{
        packet::{Packet, be_packet},
        record::RData,
    },
};
use socket2::{Domain, Socket, Type};
use tokio::net::UdpSocket;

#[derive(Parser, Debug, Clone)]
#[command(name = "discover", version, about)]
pub struct Options {
    /// Enable debug logs
    #[arg(long, global = true)]
    verb: bool,

    /// Name to query and filter by (e.g. alice.smith or alice.smith._dhttp.local)
    #[arg(value_name = "DOMAIN", default_value = "")]
    domain: String,

    /// Bind patterns for local network interfaces
    #[arg(long = "interface", value_name = "bind", default_value = "*",
          hide = cfg!(not(debug_assertions)))]
    binds: Vec<BindPattern>,
}

fn domain_with_default_mdns_service(domain: &str) -> String {
    if domain.is_empty()
        || domain == DHTTP_MDNS_SERVICE_DOMAIN
        || domain.ends_with(&format!(".{DHTTP_MDNS_SERVICE_DOMAIN}"))
    {
        domain.to_owned()
    } else {
        format!("{domain}.{DHTTP_MDNS_SERVICE_DOMAIN}")
    }
}

fn discovery_query(with_suffix: &str) -> Packet {
    let mut query = Packet::query(DHTTP_MDNS_SERVICE_DOMAIN, 0);
    // Keep the service question for discovery. Some peers answer only the exact name.
    if !with_suffix.is_empty() && with_suffix != DHTTP_MDNS_SERVICE_DOMAIN {
        query
            .questions
            .extend(Packet::query(with_suffix, 0).questions);
    }
    query
}

fn init_tracing(verb: bool) {
    tracing_subscriber::fmt()
        .with_ansi(std::io::stderr().is_terminal())
        .with_timer(tracing_subscriber::fmt::time::LocalTime::rfc_3339())
        .with_writer(std::io::stderr)
        .with_max_level(if verb {
            tracing_subscriber::filter::LevelFilter::DEBUG
        } else {
            tracing_subscriber::filter::LevelFilter::OFF
        })
        .init();
}

pub async fn run(options: Options) {
    init_tracing(options.verb);

    let domain = options.domain.trim_end_matches('.').to_ascii_lowercase();
    let with_suffix = domain_with_default_mdns_service(&domain);
    let query = match discovery_query(&with_suffix).to_bytes() {
        Ok(query) => query,
        Err(error) => {
            eprintln!("Failed to encode mDNS discovery query: {error}");
            return;
        }
    };

    let bindings = async {
        dhttp::init().await?;
        dhttp::active_bindings()
    }
    .await;
    let bindings = match bindings {
        Ok(bindings) => bindings,
        Err(error) => {
            eprintln!("Failed to initialize interfaces: {error}");
            return;
        }
    };
    let mut sockets = Vec::new();
    for dhttp::NetworkBinding { address, device } in bindings {
        if !options
            .binds
            .iter()
            .any(|p| p == "*" || p == device.as_str() || p == &address.ip().to_string())
        {
            continue;
        }
        let Some(udp) = qprotocol::Dock::global().find_socket(address) else {
            continue;
        };
        match discovery_socket(address.ip(), udp.ifindex()) {
            Ok(socket) => sockets.push(socket),
            Err(error) => {
                tracing::warn!(%error, device = device.as_str(), "failed to bind mDNS discovery")
            }
        }
    }
    let (sender, mut receiver) = tokio::sync::mpsc::channel(64);
    let mut tasks = tokio::task::JoinSet::new();
    for (socket, target) in sockets {
        let sender = sender.clone();
        let query = query.clone();
        tasks.spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
            let mut buffer = [0u8; 9001];
            loop {
                tokio::select! {
                    _ = interval.tick() => { if let Err(error) = socket.send_to(&query, target).await { tracing::warn!(%error, "mDNS discovery query failed"); } }
                    received = socket.recv_from(&mut buffer) => {
                        let (size, _) = match received { Ok(result) => result, Err(_) => break };
                        if size > 9000 { continue; }
                        if let Ok((_, packet)) = be_packet(&buffer[..size])
                            && !packet.answers.is_empty() && sender.send(packet).await.is_err() { break; }
                    }
                }
            }
        });
    }
    drop(sender);
    let matches_domain = |name: &str, domain: &str| {
        if domain.is_empty() {
            true
        } else {
            name == domain || name.ends_with(&format!(".{domain}"))
        }
    };

    let mut domain_set = HashSet::new();

    while let Some(packet) = receiver.recv().await {
        let records: HashMap<_, HashSet<_>> = packet
            .answers
            .iter()
            .filter(|a| {
                matches_domain(a.name(), &domain) || matches_domain(a.name(), with_suffix.as_str())
            })
            .fold(HashMap::new(), |mut map, record| {
                map.entry(record.name().to_string())
                    .or_default()
                    .insert(record.data().clone());
                map
            });
        for (name, rdata_set) in records {
            if !domain_set.insert(name.clone()) {
                continue;
            }
            let host = name.trim_end_matches('.');
            if let Some(short) = host.to_ascii_lowercase().strip_suffix(".dhttp.net") {
                println!("Name: {short}~");
            } else {
                println!("Name: {name}");
            }
            for rdata in rdata_set {
                match rdata {
                    RData::A(ip) => println!("{ip}"),
                    RData::AAAA(ip) => println!("{ip}"),
                    RData::E(ep) => println!("{ep}"),
                    _ => continue,
                }
            }
        }
    }
}

fn discovery_socket(
    ip: std::net::IpAddr,
    index: u32,
) -> std::io::Result<(UdpSocket, std::net::SocketAddr)> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
    let socket = Socket::new(
        if ip.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        },
        Type::DGRAM,
        None,
    )?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    #[cfg(not(target_os = "windows"))]
    socket.set_reuse_port(true)?;
    let target = match ip {
        IpAddr::V4(ip) => {
            socket.bind(&SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 5353).into())?;
            let group = Ipv4Addr::new(224, 0, 0, 251);
            socket.join_multicast_v4(&group, &ip)?;
            socket.set_multicast_if_v4(&ip)?;
            socket.set_multicast_loop_v4(true)?;
            SocketAddr::new(group.into(), 5353)
        }
        IpAddr::V6(_) => {
            socket.set_only_v6(true)?;
            socket.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 5353).into())?;
            let group = "ff02::fb".parse::<Ipv6Addr>().unwrap();
            socket.join_multicast_v6(&group, index)?;
            socket.set_multicast_if_v6(index)?;
            socket.set_multicast_loop_v6(true)?;
            SocketAddrV6::new(group, 5353, 0, index).into()
        }
    };
    Ok((UdpSocket::from_std(socket.into())?, target))
}

#[cfg(test)]
#[path = "../tests/unit/lib.rs"]
mod tests;

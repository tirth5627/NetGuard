use crate::models::{PacketInfo, TrafficStats};
use crate::protocols::detect_app_protocol;
use pcap::{Capture, Device};
use pnet::packet::{
    arp::ArpPacket,
    ethernet::{EtherTypes, EthernetPacket},
    icmp::IcmpPacket,
    ip::IpNextHeaderProtocols,
    ipv4::Ipv4Packet,
    ipv6::Ipv6Packet,
    tcp::TcpPacket,
    udp::UdpPacket,
    Packet,
};

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use tokio::sync::broadcast;

static PACKET_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Determine a list of local IPs so we can figure out direction
fn get_local_ips() -> Vec<String> {
    let mut ips = Vec::new();
    if let Ok(devices) = Device::list() {
        for dev in devices {
            for addr in &dev.addresses {
                ips.push(addr.addr.to_string());
            }
        }
    }
    ips
}

/// Start the packet capture loop on the given interface.
/// Parsed packets are sent via the broadcast channel.
pub fn start_capture(
    interface_name: String,
    tx: broadcast::Sender<String>,
    stats: Arc<Mutex<TrafficStats>>,
) {
    std::thread::spawn(move || {
        let local_ips = get_local_ips();

        // Open the capture device
        let mut cap = match Capture::from_device(interface_name.as_str()) {
            Ok(cap) => match cap.promisc(true).snaplen(65535).timeout(1000).open() {
                Ok(cap) => cap,
                Err(e) => {
                    eprintln!("[capture] Failed to open device '{}': {}", interface_name, e);
                    return;
                }
            },
            Err(e) => {
                eprintln!(
                    "[capture] Failed to find device '{}': {}",
                    interface_name, e
                );
                return;
            }
        };

        println!(
            "[capture] ✅ Listening on interface: {}",
            interface_name
        );

        // Rate limiter: don't send more than ~200 packets/sec to the UI
        let mut last_send = std::time::Instant::now();
        let min_interval = std::time::Duration::from_millis(5);

        loop {
            match cap.next_packet() {
                Ok(packet) => {
                    let raw = packet.data;
                    if let Some(eth) = EthernetPacket::new(raw) {
                        let packet_info = parse_ethernet(&eth, &local_ips);

                        // Update stats
                        {
                            let mut s = stats.lock().unwrap();
                            s.total_packets += 1;
                            s.total_bytes += packet_info.length as u64;
                            match packet_info.protocol.as_str() {
                                "TCP" => s.tcp_count += 1,
                                "UDP" => s.udp_count += 1,
                                "ICMP" | "ICMPv6" => s.icmp_count += 1,
                                "ARP" => s.arp_count += 1,
                                _ => s.other_count += 1,
                            }
                            if let Some(ref app) = packet_info.app_protocol {
                                match app.as_str() {
                                    "DNS" | "mDNS" => s.dns_count += 1,
                                    "HTTP" | "HTTP*" => s.http_count += 1,
                                    "TLS/HTTPS" | "HTTPS" => s.tls_count += 1,
                                    _ => {}
                                }
                            }

                            // Track top talkers
                            let ip = if packet_info.direction == "Outbound" {
                                packet_info.dst_ip.clone()
                            } else {
                                packet_info.src_ip.clone()
                            };
                            if !ip.is_empty() && ip != "N/A" {
                                // We'll rebuild top_talkers from a hashmap periodically
                                // For simplicity, we use a separate counter map
                            }
                        }

                        // Rate-limit WebSocket sends
                        let now = std::time::Instant::now();
                        if now.duration_since(last_send) >= min_interval {
                            if let Ok(json) = serde_json::to_string(&packet_info) {
                                let _ = tx.send(json);
                            }
                            last_send = now;
                        }
                    }
                }
                Err(pcap::Error::TimeoutExpired) => {
                    // Normal on Windows — no packets in the timeout window
                    continue;
                }
                Err(e) => {
                    eprintln!("[capture] Error reading packet: {}", e);
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
    });
}

/// Parse an Ethernet frame into a PacketInfo
fn parse_ethernet(eth: &EthernetPacket, local_ips: &[String]) -> PacketInfo {
    let id = PACKET_COUNTER.fetch_add(1, Ordering::Relaxed);
    let timestamp = chrono::Local::now().format("%H:%M:%S%.3f").to_string();
    let src_mac = format!("{}", eth.get_source());
    let dst_mac = format!("{}", eth.get_destination());

    let mut info = PacketInfo {
        id,
        timestamp,
        src_mac,
        dst_mac,
        ether_type: String::new(),
        src_ip: "N/A".to_string(),
        dst_ip: "N/A".to_string(),
        protocol: "Unknown".to_string(),
        ttl: 0,
        src_port: None,
        dst_port: None,
        tcp_flags: None,
        app_protocol: None,
        app_details: None,
        length: eth.packet().len() as u32,
        direction: "Unknown".to_string(),
    };

    match eth.get_ethertype() {
        EtherTypes::Ipv4 => {
            info.ether_type = "IPv4".to_string();
            if let Some(ipv4) = Ipv4Packet::new(eth.payload()) {
                parse_ipv4(&ipv4, &mut info, local_ips);
            }
        }
        EtherTypes::Ipv6 => {
            info.ether_type = "IPv6".to_string();
            if let Some(ipv6) = Ipv6Packet::new(eth.payload()) {
                parse_ipv6(&ipv6, &mut info, local_ips);
            }
        }
        EtherTypes::Arp => {
            info.ether_type = "ARP".to_string();
            info.protocol = "ARP".to_string();
            if let Some(arp) = ArpPacket::new(eth.payload()) {
                info.src_ip = format!("{}", arp.get_sender_proto_addr());
                info.dst_ip = format!("{}", arp.get_target_proto_addr());
                info.app_details = Some(format!("Op: {:?}", arp.get_operation()));
            }
        }
        other => {
            info.ether_type = format!("0x{:04x}", other.0);
            info.protocol = format!("EtherType(0x{:04x})", other.0);
        }
    }

    info
}

/// Parse IPv4 layer
fn parse_ipv4(ipv4: &Ipv4Packet, info: &mut PacketInfo, local_ips: &[String]) {
    info.src_ip = format!("{}", ipv4.get_source());
    info.dst_ip = format!("{}", ipv4.get_destination());
    info.ttl = ipv4.get_ttl();

    // Direction
    if local_ips.contains(&info.src_ip) {
        info.direction = "Outbound".to_string();
    } else if local_ips.contains(&info.dst_ip) {
        info.direction = "Inbound".to_string();
    } else {
        info.direction = "Forward".to_string();
    }

    match ipv4.get_next_level_protocol() {
        IpNextHeaderProtocols::Tcp => {
            info.protocol = "TCP".to_string();
            if let Some(tcp) = TcpPacket::new(ipv4.payload()) {
                parse_tcp(&tcp, info);
            }
        }
        IpNextHeaderProtocols::Udp => {
            info.protocol = "UDP".to_string();
            if let Some(udp) = UdpPacket::new(ipv4.payload()) {
                parse_udp(&udp, info);
            }
        }
        IpNextHeaderProtocols::Icmp => {
            info.protocol = "ICMP".to_string();
            if let Some(icmp) = IcmpPacket::new(ipv4.payload()) {
                info.app_details = Some(format!(
                    "Type: {:?}, Code: {:?}",
                    icmp.get_icmp_type(),
                    icmp.get_icmp_code()
                ));
            }
        }
        other => {
            info.protocol = format!("IP({})", other.0);
        }
    }
}

/// Parse IPv6 layer
fn parse_ipv6(ipv6: &Ipv6Packet, info: &mut PacketInfo, local_ips: &[String]) {
    info.src_ip = format!("{}", ipv6.get_source());
    info.dst_ip = format!("{}", ipv6.get_destination());
    info.ttl = ipv6.get_hop_limit();

    if local_ips.contains(&info.src_ip) {
        info.direction = "Outbound".to_string();
    } else if local_ips.contains(&info.dst_ip) {
        info.direction = "Inbound".to_string();
    } else {
        info.direction = "Forward".to_string();
    }

    match ipv6.get_next_header() {
        IpNextHeaderProtocols::Tcp => {
            info.protocol = "TCP".to_string();
            if let Some(tcp) = TcpPacket::new(ipv6.payload()) {
                parse_tcp(&tcp, info);
            }
        }
        IpNextHeaderProtocols::Udp => {
            info.protocol = "UDP".to_string();
            if let Some(udp) = UdpPacket::new(ipv6.payload()) {
                parse_udp(&udp, info);
            }
        }
        IpNextHeaderProtocols::Icmpv6 => {
            info.protocol = "ICMPv6".to_string();
        }
        other => {
            info.protocol = format!("IPv6Next({})", other.0);
        }
    }
}

/// Parse TCP header and detect L7
fn parse_tcp(tcp: &TcpPacket, info: &mut PacketInfo) {
    info.src_port = Some(tcp.get_source());
    info.dst_port = Some(tcp.get_destination());

    // TCP flags
    let mut flags = Vec::new();
    if tcp.get_flags() & 0x02 != 0 {
        flags.push("SYN");
    }
    if tcp.get_flags() & 0x10 != 0 {
        flags.push("ACK");
    }
    if tcp.get_flags() & 0x01 != 0 {
        flags.push("FIN");
    }
    if tcp.get_flags() & 0x04 != 0 {
        flags.push("RST");
    }
    if tcp.get_flags() & 0x08 != 0 {
        flags.push("PSH");
    }
    if tcp.get_flags() & 0x20 != 0 {
        flags.push("URG");
    }
    info.tcp_flags = Some(flags.join(","));

    // L7 detection
    let payload = tcp.payload();
    let (app, details) = detect_app_protocol(info.src_port, info.dst_port, payload, "TCP");
    info.app_protocol = app;
    if info.app_details.is_none() {
        info.app_details = details;
    }
}

/// Parse UDP header and detect L7
fn parse_udp(udp: &UdpPacket, info: &mut PacketInfo) {
    info.src_port = Some(udp.get_source());
    info.dst_port = Some(udp.get_destination());

    let payload = udp.payload();
    let (app, details) = detect_app_protocol(info.src_port, info.dst_port, payload, "UDP");
    info.app_protocol = app;
    if info.app_details.is_none() {
        info.app_details = details;
    }
}

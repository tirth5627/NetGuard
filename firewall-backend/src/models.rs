use serde::Serialize;

/// Represents a parsed packet with information across all OSI layers
#[derive(Debug, Clone, Serialize)]
pub struct PacketInfo {
    pub id: u64,
    pub timestamp: String,

    // L2 — Data Link
    pub src_mac: String,
    pub dst_mac: String,
    pub ether_type: String,

    // L3 — Network
    pub src_ip: String,
    pub dst_ip: String,
    pub protocol: String,
    pub ttl: u8,

    // L4 — Transport
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<String>,

    // L7 — Application
    pub app_protocol: Option<String>,
    pub app_details: Option<String>,

    // Meta
    pub length: u32,
    pub direction: String,
}

/// Aggregate statistics for the dashboard
#[derive(Debug, Clone, Serialize, Default)]
pub struct TrafficStats {
    pub total_packets: u64,
    pub total_bytes: u64,
    pub tcp_count: u64,
    pub udp_count: u64,
    pub icmp_count: u64,
    pub arp_count: u64,
    pub other_count: u64,
    pub dns_count: u64,
    pub http_count: u64,
    pub tls_count: u64,
    pub packets_per_second: f64,
    pub top_talkers: Vec<(String, u64)>,
}

/// Network interface info returned by the REST API
#[derive(Debug, Clone, Serialize)]
pub struct InterfaceInfo {
    pub name: String,
    pub description: String,
    pub addresses: Vec<String>,
}

/// L7 protocol detection via port mapping and payload inspection

/// Detect application-layer protocol from ports and TCP payload
pub fn detect_app_protocol(
    src_port: Option<u16>,
    dst_port: Option<u16>,
    payload: &[u8],
    transport_proto: &str,
) -> (Option<String>, Option<String>) {
    let sport = src_port.unwrap_or(0);
    let dport = dst_port.unwrap_or(0);

    // DNS — UDP/TCP port 53
    if sport == 53 || dport == 53 {
        let details = parse_dns_query(payload);
        return (Some("DNS".to_string()), details);
    }

    // DHCP — UDP ports 67/68
    if (sport == 67 || sport == 68) && (dport == 67 || dport == 68) {
        return (Some("DHCP".to_string()), Some("DHCP message".to_string()));
    }

    // HTTP — check payload for HTTP methods / status lines
    if transport_proto == "TCP" && !payload.is_empty() {
        if let Some(details) = detect_http(payload) {
            return (Some("HTTP".to_string()), Some(details));
        }
    }

    // TLS/HTTPS — detect ClientHello and extract SNI
    if transport_proto == "TCP" && (dport == 443 || sport == 443) {
        if let Some(sni) = extract_tls_sni(payload) {
            return (
                Some("TLS/HTTPS".to_string()),
                Some(format!("SNI: {}", sni)),
            );
        }
        return (Some("TLS/HTTPS".to_string()), None);
    }

    // SSH — port 22, check for SSH- prefix
    if sport == 22 || dport == 22 {
        if payload.len() >= 4 && &payload[..4] == b"SSH-" {
            let version = String::from_utf8_lossy(
                &payload[..payload.iter().position(|&b| b == b'\n').unwrap_or(payload.len().min(64))]
            );
            return (Some("SSH".to_string()), Some(version.to_string()));
        }
        return (Some("SSH".to_string()), None);
    }

    // SMTP
    if dport == 25 || dport == 587 || sport == 25 || sport == 587 {
        return (Some("SMTP".to_string()), None);
    }

    // FTP
    if dport == 21 || sport == 21 {
        return (Some("FTP".to_string()), None);
    }

    // NTP
    if dport == 123 || sport == 123 {
        return (Some("NTP".to_string()), None);
    }

    // MDNS
    if dport == 5353 || sport == 5353 {
        let details = parse_dns_query(payload);
        return (Some("mDNS".to_string()), details);
    }

    // LLMNR
    if dport == 5355 || sport == 5355 {
        return (Some("LLMNR".to_string()), None);
    }

    // SSDP / UPnP
    if dport == 1900 || sport == 1900 {
        return (Some("SSDP".to_string()), None);
    }

    // NBNS (NetBIOS)
    if dport == 137 || sport == 137 || dport == 138 || sport == 138 {
        return (Some("NetBIOS".to_string()), None);
    }

    // RDP
    if dport == 3389 || sport == 3389 {
        return (Some("RDP".to_string()), None);
    }

    // Well-known HTTPS ports
    if dport == 8443 || sport == 8443 {
        return (Some("HTTPS".to_string()), None);
    }

    // HTTP alternate ports
    if dport == 8080 || dport == 8000 || dport == 3000 || sport == 8080 || sport == 8000 || sport == 3000 {
        if transport_proto == "TCP" && !payload.is_empty() {
            if let Some(details) = detect_http(payload) {
                return (Some("HTTP".to_string()), Some(details));
            }
        }
        return (Some("HTTP*".to_string()), None);
    }

    (None, None)
}

/// Detect HTTP by inspecting payload bytes for method keywords or status lines
fn detect_http(payload: &[u8]) -> Option<String> {
    if payload.len() < 4 {
        return None;
    }

    let methods = [
        b"GET " as &[u8],
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"HTTP/",
    ];

    for method in &methods {
        if payload.len() >= method.len() && &payload[..method.len()] == *method {
            // Try to extract the first line
            let end = payload
                .iter()
                .position(|&b| b == b'\r' || b == b'\n')
                .unwrap_or(payload.len().min(120));
            let first_line = String::from_utf8_lossy(&payload[..end]);

            // Try to extract Host header
            if let Some(host) = extract_http_host(payload) {
                return Some(format!("{} | Host: {}", first_line, host));
            }
            return Some(first_line.to_string());
        }
    }
    None
}

/// Extract Host header from an HTTP request payload
fn extract_http_host(payload: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(payload);
    for line in text.split('\n') {
        let line = line.trim();
        if line.len() > 6 {
            let lower = line[..5].to_lowercase();
            if lower == "host:" {
                return Some(line[5..].trim().to_string());
            }
        }
    }
    None
}

/// Extract SNI from a TLS ClientHello message
fn extract_tls_sni(payload: &[u8]) -> Option<String> {
    // TLS record: content_type(1) + version(2) + length(2) + handshake
    // Handshake: type(1) + length(3) + client_version(2) + random(32) + ...
    if payload.len() < 44 {
        return None;
    }

    // Check: content_type == 0x16 (Handshake), handshake_type == 0x01 (ClientHello)
    if payload[0] != 0x16 {
        return None;
    }
    if payload.len() > 5 && payload[5] != 0x01 {
        return None;
    }

    // Skip to session_id_length after: record_header(5) + handshake_header(4) + client_version(2) + random(32) = offset 43
    let offset = 43;
    if offset >= payload.len() {
        return None;
    }
    let session_id_len = payload[offset] as usize;
    let offset = offset + 1 + session_id_len;

    // Cipher suites length (2 bytes)
    if offset + 2 > payload.len() {
        return None;
    }
    let cipher_suites_len = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
    let offset = offset + 2 + cipher_suites_len;

    // Compression methods length (1 byte)
    if offset + 1 > payload.len() {
        return None;
    }
    let comp_methods_len = payload[offset] as usize;
    let offset = offset + 1 + comp_methods_len;

    // Extensions length (2 bytes)
    if offset + 2 > payload.len() {
        return None;
    }
    let extensions_len = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
    let mut ext_offset = offset + 2;
    let ext_end = ext_offset + extensions_len;

    // Walk extensions looking for SNI (type 0x0000)
    while ext_offset + 4 <= ext_end && ext_offset + 4 <= payload.len() {
        let ext_type = u16::from_be_bytes([payload[ext_offset], payload[ext_offset + 1]]);
        let ext_len =
            u16::from_be_bytes([payload[ext_offset + 2], payload[ext_offset + 3]]) as usize;
        ext_offset += 4;

        if ext_type == 0x0000 {
            // SNI extension: sni_list_length(2) + sni_type(1) + sni_length(2) + hostname
            if ext_offset + 5 <= payload.len() && ext_offset + 5 <= ext_end {
                let sni_name_len = u16::from_be_bytes([
                    payload[ext_offset + 3],
                    payload[ext_offset + 4],
                ]) as usize;
                let name_start = ext_offset + 5;
                let name_end = name_start + sni_name_len;
                if name_end <= payload.len() {
                    return String::from_utf8(payload[name_start..name_end].to_vec()).ok();
                }
            }
        }
        ext_offset += ext_len;
    }
    None
}

/// Parse a DNS query name from payload (after the 12-byte DNS header)
fn parse_dns_query(payload: &[u8]) -> Option<String> {
    if payload.len() < 13 {
        return None;
    }
    // DNS header is 12 bytes, then the query section starts
    let mut offset = 12;
    let mut parts = Vec::new();

    loop {
        if offset >= payload.len() {
            break;
        }
        let label_len = payload[offset] as usize;
        if label_len == 0 {
            break;
        }
        offset += 1;
        if offset + label_len > payload.len() {
            break;
        }
        if let Ok(label) = std::str::from_utf8(&payload[offset..offset + label_len]) {
            parts.push(label.to_string());
        }
        offset += label_len;
    }

    if parts.is_empty() {
        None
    } else {
        Some(format!("Query: {}", parts.join(".")))
    }
}

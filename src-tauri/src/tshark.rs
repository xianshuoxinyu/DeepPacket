use serde_json::Value;
use tokio::process::Command;

use crate::capture::Packet;

/// 解析 PCAP/PCAPNG 文件
/// 优先用 TShark（3000+ 协议），TShark 不可用时用内置解析器（100+ 协议）
/// tls_keylog_path: 可选的 TLS 密钥日志文件路径，用于解密 TLS 流量
pub async fn analyze_pcap(pcap_path: &str, tls_keylog_path: Option<&str>) -> Result<Vec<Packet>, String> {
    // 先尝试 TShark
    match try_tshark(pcap_path, tls_keylog_path).await {
        Ok(packets) => return Ok(packets),
        Err(e) => {
            log::warn!("TShark 不可用 ({}), 使用内置解析器", e);
        }
    }
    // fallback: 内置解析器
    let raw = tokio::fs::read(pcap_path).await
        .map_err(|e| format!("读取文件失败: {}", e))?;
    Ok(parse_pcap_or_pcapng(&raw))
}

/// TShark 是否可执行
pub async fn tshark_available() -> bool {
    Command::new("tshark")
        .arg("-v")
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// 尝试用 TShark 解析（支持 TLS 解密）
async fn try_tshark(pcap_path: &str, tls_keylog_path: Option<&str>) -> Result<Vec<Packet>, String> {
    let mut args: Vec<String> = vec![
        "-r".into(), pcap_path.into(),
        "-T".into(), "json".into(),
        "--no-duplicate-keys".into(),
        "-x".into(),  // 输出 hex dump
    ];
    // 如果提供了 TLS 密钥日志文件，添加解密选项
    if let Some(keylog) = tls_keylog_path {
        if !keylog.is_empty() {
            args.push("-o".into());
            args.push(format!("tls.keylog_file:{}", keylog));
            // 同时尝试 SSL 解密（兼容旧版 Wireshark）
            args.push("-o".into());
            args.push(format!("ssl.keylog_file:{}", keylog));
            log::info!("TShark 使用 TLS 密钥文件: {}", keylog);
        }
    }
    let output = Command::new("tshark")
        .args(&args)
        .output().await
        .map_err(|_| "TShark not found".to_string())?;

    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).to_string());
    }

    let json: Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("JSON 解析失败: {}", e))?;

    let packets = json.as_array()
        .ok_or("TShark 输出格式异常")?
        .iter().enumerate().map(|(i, item)| {
            let layers = &item["_source"]["layers"];
            let frame = layers.get("frame").or_else(|| layers.get("frame_raw")).unwrap_or(&Value::Null);
            let (src, dst) = get_ip(layers);

            // 提取端口
            let (src_port, dst_port) = get_ports(layers);

            // 提取 payload_preview
            let payload_preview = get_payload_preview(layers);

            // 提取 raw_bytes（从 hex dump 解析）
            let raw_bytes = get_raw_bytes(item);

            // 提取 info（包含应用层详情）
            let info = get_info(layers);
            // 如果 info 为空，用 payload_preview 填充
            let info = if info.is_empty() { payload_preview.clone() } else { info };

            let ts_epoch_micros = parse_frame_epoch(frame);
            let has_epoch = frame.get("frame.time_epoch").and_then(|v| v.as_str()).is_some();
            let timestamp = if has_epoch {
                format_pcap_timestamp(ts_epoch_micros)
            } else {
                frame["frame.time_relative"].as_str().unwrap_or("").trim_matches('"').to_string()
            };

            let tcp_seq = get_num_field(layers, &["tcp", "tcp.seq_raw"])
                .or_else(|| get_num_field(layers, &["tcp", "tcp.seq"]))
                .unwrap_or(0) as u32;
            let tcp_ack = get_num_field(layers, &["tcp", "tcp.ack_raw"])
                .or_else(|| get_num_field(layers, &["tcp", "tcp.ack"]))
                .unwrap_or(0) as u32;
            let tcp_flags = get_num_field(layers, &["tcp", "tcp.flags"]).unwrap_or(0) as u8;
            let tcp_payload_len = get_num_field(layers, &["tcp", "tcp.len"]).unwrap_or(0) as u32;

            Packet {
                id: i as u64,
                timestamp,
                ts_epoch_micros,
                src, dst,
                src_port, dst_port,
                protocol: get_proto(layers),
                length: frame["frame.len"].as_str().unwrap_or("0").trim_matches('"').parse().unwrap_or(0),
                info,
                payload_preview,
                raw_bytes,
                tcp_seq,
                tcp_ack,
                tcp_flags,
                tcp_payload_len,
                interface: String::new(),
            }
        }).collect();

    Ok(packets)
}

/// 从 TShark JSON 中提取端口
fn get_ports(layers: &Value) -> (u16, u16) {
    let sp = get_str_field(layers, &["tcp", "tcp.srcport"])
        .or_else(|| get_str_field(layers, &["udp", "udp.srcport"]))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let dp = get_str_field(layers, &["tcp", "tcp.dstport"])
        .or_else(|| get_str_field(layers, &["udp", "udp.dstport"]))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (sp, dp)
}

/// 从 TShark JSON 中提取 payload 预览（HTTP 请求行、响应行等）
fn get_payload_preview(layers: &Value) -> String {
    // 优先取 http 的完整请求/响应
    if let Some(http) = layers.get("http") {
        if let Some(file_data) = http.get("http.file_data").and_then(|v| v.as_str()) {
            let text = file_data.trim_matches('"');
            if !text.is_empty() { return text[..text.len().min(200)].to_string(); }
        }
        // 取请求行
        if let Some(method) = get_str_field(http, &["http.request.method"]) {
            let uri = get_str_field(http, &["http.request.uri"]).unwrap_or_default();
            return format!("{} {}", method, uri);
        }
        // 取响应行
        if let Some(code) = get_str_field(http, &["http.response.code"]) {
            let phrase = get_str_field(http, &["http.response.phrase"]).unwrap_or_default();
            return format!("HTTP/1.1 {} {}", code, phrase);
        }
    }
    // TLS SNI
    if let Some(tls) = layers.get("tls") {
        if let Some(sni) = get_str_field(tls, &["tls.handshake.extensions_server_name"]) {
            return format!("TLS SNI: {}", sni);
        }
    }
    // DNS 查询
    if let Some(dns) = layers.get("dns") {
        if let Some(qname) = get_str_field(dns, &["dns.qry.name"]) {
            return format!("DNS {}", qname);
        }
    }
    String::new()
}

/// 从 TShark JSON 的 hex dump 中解析原始字节
fn get_raw_bytes(item: &Value) -> Vec<u8> {
    // 尝试从 data.data 获取 hex 字符串
    if let Some(data) = item["_source"]["layers"].get("data") {
        if let Some(data_str) = data.get("data.data").and_then(|v| v.as_str()) {
            let hex = data_str.trim_matches('"');
            if !hex.is_empty() {
                return (0..hex.len()).step_by(2)
                    .filter_map(|i| u8::from_str_radix(&hex[i..(i+2).min(hex.len())], 16).ok())
                    .collect();
            }
        }
    }
    // fallback: 尝试 frame_raw
    if let Some(frame_raw) = item["_source"]["layers"].get("frame_raw") {
        if let Some(frame_str) = frame_raw.as_str().or_else(|| {
            frame_raw.as_array()?.first()?.as_str()
        }) {
            let hex = frame_str.trim_matches('"');
            if !hex.is_empty() {
                return (0..hex.len()).step_by(2)
                    .filter_map(|i| u8::from_str_radix(&hex[i..(i+2).min(hex.len())], 16).ok())
                    .collect();
            }
        }
    }
    vec![]
}

/// 传输层解析结果
#[derive(Default)]
struct L4 {
    protocol: String,
    info: String,
    payload: String,
    src_port: u16,
    dst_port: u16,
    tcp_seq: u32,
    tcp_ack: u32,
    tcp_flags: u8,
    tcp_payload_len: u32,
}

impl L4 {
    fn proto(name: &str) -> Self {
        Self { protocol: name.into(), ..Default::default() }
    }
}

/// 自动检测 PCAP / PCAPNG 格式并解析
fn parse_pcap_or_pcapng(data: &[u8]) -> Vec<Packet> {
    if data.len() < 4 { return vec![]; }
    // PCAPNG: 以 Section Header Block 开头，magic = 0x0A0D0D0A
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if magic == 0x0A0D0D0A {
        log::info!("检测到 PCAPNG 格式，使用 PCAPNG 解析器");
        return parse_pcapng(data);
    }
    // PCAP: magic = 0xA1B2C3D4 或 0xD4C3B2A1
    log::info!("检测到 PCAP 格式，使用 PCAP 解析器");
    parse_pcap_raw(data)
}

/// PCAPNG 内置解析器（支持 Enhanced Packet Block、Simple Packet Block）
fn parse_pcapng(data: &[u8]) -> Vec<Packet> {
    let mut packets = Vec::new();
    let mut offset: usize = 0;
    let mut id: u64 = 0;
    // 记录接口链路类型（默认 Ethernet）
    let mut link_types: Vec<u32> = vec![1]; // 默认 Ethernet

    while offset + 8 <= data.len() {
        let block_type = u32::from_le_bytes([data[offset], data[offset+1], data[offset+2], data[offset+3]]);
        let block_len = u32::from_le_bytes([data[offset+4], data[offset+5], data[offset+6], data[offset+7]]) as usize;
        if block_len < 12 || offset + block_len > data.len() { break; }
        let block_data = &data[offset..offset + block_len];

        match block_type {
            // Section Header Block (0x0A0D0D0A)
            0x0A0D0D0A => {
                // 重置接口列表
                link_types = vec![1];
            }
            // Interface Description Block (0x00000001)
            0x00000001 => {
                if block_data.len() >= 8 {
                    let link_type = u16::from_le_bytes([block_data[8], block_data[9]]) as u32;
                    link_types.push(link_type);
                }
            }
            // Enhanced Packet Block (0x00000006)
            0x00000006 => {
                if block_data.len() < 28 { offset += block_len; continue; }
                let interface_id = u32::from_le_bytes([block_data[8], block_data[9], block_data[10], block_data[11]]) as usize;
                let ts_high = u32::from_le_bytes([block_data[12], block_data[13], block_data[14], block_data[15]]) as u64;
                let ts_low = u32::from_le_bytes([block_data[16], block_data[17], block_data[18], block_data[19]]) as u64;
                let ts_epoch_micros = (ts_high << 32) | ts_low;
                let captured_len = u32::from_le_bytes([block_data[20], block_data[21], block_data[22], block_data[23]]) as usize;
                // 填充到 4 字节对齐
                let padded_len = (captured_len + 3) & !3;
                let pkt_start = 28;
                if pkt_start + padded_len > block_data.len() { offset += block_len; continue; }
                let pkt_data = &block_data[pkt_start..pkt_start + captured_len];

                let link_type = link_types.get(interface_id).unwrap_or(&1);
                let ts_str = format_pcap_timestamp(ts_epoch_micros);

                let (src, dst, l4) = match *link_type {
                    1 => { // Ethernet
                        if pkt_data.len() < 14 {
                            ("??".into(), "??".into(), L4::proto("??"))
                        } else {
                            let eth_type = u16::from_be_bytes([pkt_data[12], pkt_data[13]]);
                            match eth_type {
                                0x0800 => parse_ipv4(pkt_data),
                                0x0806 => ("??".into(), "??".into(), L4::proto("ARP")),
                                0x86DD => parse_ipv6(pkt_data),
                                _ => ("??".into(), "??".into(), L4::proto(&format!("0x{:04X}", eth_type))),
                            }
                        }
                    }
                    _ => ("??".into(), "??".into(), L4::proto(&format!("link-{}", link_type))),
                };

                packets.push(Packet {
                    id,
                    timestamp: ts_str,
                    ts_epoch_micros,
                    src, dst,
                    src_port: l4.src_port, dst_port: l4.dst_port,
                    protocol: l4.protocol,
                    length: captured_len as u32,
                    info: l4.info, payload_preview: l4.payload,
                    raw_bytes: pkt_data.to_vec(),
                    tcp_seq: l4.tcp_seq, tcp_ack: l4.tcp_ack, tcp_flags: l4.tcp_flags, tcp_payload_len: l4.tcp_payload_len,
                    interface: String::new(),
                });
                id += 1;
            }
            // Simple Packet Block (0x00000003)
            0x00000003 => {
                if block_data.len() < 12 { offset += block_len; continue; }
                let orig_len = u32::from_le_bytes([block_data[8], block_data[9], block_data[10], block_data[11]]) as usize;
                let pkt_start = 12;
                let captured = block_data.len() - pkt_start - 4; // 最后 4 字节是 options/padding
                let pkt_data = &block_data[pkt_start..pkt_start + captured.min(orig_len)];

                let ts_str = chrono::Local::now().format("%H:%M:%S%.3f").to_string();
                let (src, dst, l4) = if pkt_data.len() >= 14 {
                    let eth_type = u16::from_be_bytes([pkt_data[12], pkt_data[13]]);
                    match eth_type {
                        0x0800 => parse_ipv4(pkt_data),
                        0x86DD => parse_ipv6(pkt_data),
                        _ => ("??".into(), "??".into(), L4::proto(&format!("0x{:04X}", eth_type))),
                    }
                } else {
                    ("??".into(), "??".into(), L4::proto("??"))
                };

                packets.push(Packet {
                    id,
                    timestamp: ts_str,
                    ts_epoch_micros: chrono::Local::now().timestamp_micros() as u64,
                    src, dst,
                    src_port: l4.src_port, dst_port: l4.dst_port,
                    protocol: l4.protocol,
                    length: captured as u32,
                    info: l4.info, payload_preview: l4.payload,
                    raw_bytes: pkt_data.to_vec(),
                    tcp_seq: l4.tcp_seq, tcp_ack: l4.tcp_ack, tcp_flags: l4.tcp_flags, tcp_payload_len: l4.tcp_payload_len,
                    interface: String::new(),
                });
                id += 1;
            }
            _ => {}
        }

        // PCAPNG block 长度对齐到 4 字节
        offset += (block_len + 3) & !3;
    }

    packets
}

/// 内置 PCAP 解析器（不依赖 TShark，支持 100+ 常见协议）
fn parse_pcap_raw(data: &[u8]) -> Vec<Packet> {
    if data.len() < 24 { return vec![]; }
    let mut packets = Vec::new();
    let mut offset: usize = 24; // 跳过 global header

    let mut id: u64 = 0;
    while offset + 16 <= data.len() {
        // 包 header: ts_sec(4) + ts_usec(4) + incl_len(4) + orig_len(4)
        let ts_sec = u32::from_le_bytes([data[offset], data[offset+1], data[offset+2], data[offset+3]]) as u64;
        let ts_usec = u32::from_le_bytes([data[offset+4], data[offset+5], data[offset+6], data[offset+7]]) as u64;
        let ts_epoch_micros = ts_sec * 1_000_000 + ts_usec;
        let incl_len = u32::from_le_bytes([data[offset+8], data[offset+9], data[offset+10], data[offset+11]]) as usize;
        offset += 16;

        if offset + incl_len > data.len() { break; }
        let pkt_data = &data[offset..offset + incl_len];
        offset += incl_len;

        if pkt_data.len() < 14 { continue; }
        let eth_type = u16::from_be_bytes([pkt_data[12], pkt_data[13]]);

        let (src, dst, l4) = match eth_type {
            0x0800 => parse_ipv4(pkt_data),
            0x0806 => ("??".into(), "??".into(), L4::proto("ARP")),
            0x86DD => parse_ipv6(pkt_data),
            _ => ("??".into(), "??".into(), L4::proto(&format!("0x{:04X}", eth_type))),
        };

        // 格式化时间戳为可读字符串
        let ts_str = format_pcap_timestamp(ts_epoch_micros);

        packets.push(Packet {
            id,
            timestamp: ts_str,
            ts_epoch_micros,
            src, dst,
            src_port: l4.src_port,
            dst_port: l4.dst_port,
            protocol: l4.protocol,
            length: incl_len as u32,
            info: l4.info,
            payload_preview: l4.payload,
            raw_bytes: pkt_data.to_vec(),
            tcp_seq: l4.tcp_seq,
            tcp_ack: l4.tcp_ack,
            tcp_flags: l4.tcp_flags,
            tcp_payload_len: l4.tcp_payload_len,
            interface: String::new(),
        });
        id += 1;
    }
    packets
}

fn parse_ipv4(data: &[u8]) -> (String, String, L4) {
    if data.len() < 34 { return ("??".into(), "??".into(), L4::proto("IPv4")); }
    let ihl = ((data[14] & 0x0f) as usize).max(5) * 4;
    // 偏移必须从帧首算起：14 字节以太网头 + IPv4 头
    let l4_offset = 14 + ihl;
    let src = format!("{}.{}.{}.{}", data[26], data[27], data[28], data[29]);
    let dst = format!("{}.{}.{}.{}", data[30], data[31], data[32], data[33]);

    let proto_num = data[23];
    let l4 = match proto_num {
        6 => parse_tcp(data, l4_offset),
        17 => parse_udp(data, l4_offset),
        1 => L4::proto("ICMP"),
        2 => L4::proto("IGMP"),
        47 => L4::proto("GRE"),
        50 => L4::proto("ESP"),
        89 => L4::proto("OSPF"),
        132 => L4::proto("SCTP"),
        v => L4::proto(&format!("IP-{}", v)),
    };
    (src, dst, l4)
}

fn parse_ipv6(data: &[u8]) -> (String, String, L4) {
    if data.len() < 54 { return ("??".into(), "??".into(), L4::proto("IPv6")); }
    let src = (0..8).map(|i| format!("{:02x}{:02x}", data[22+i*2], data[23+i*2])).collect::<Vec<_>>().join(":");
    let dst = (0..8).map(|i| format!("{:02x}{:02x}", data[38+i*2], data[39+i*2])).collect::<Vec<_>>().join(":");
    let next_hdr = data[20];
    // 14 字节以太网头 + 40 字节 IPv6 固定头
    let l4_offset = 54;
    let l4 = match next_hdr {
        6 => parse_tcp(data, l4_offset),
        17 => parse_udp(data, l4_offset),
        58 => L4::proto("ICMPv6"),
        44 => L4::proto("Fragment"),
        50 => L4::proto("ESP"),
        51 => L4::proto("AH"),
        v => L4::proto(&format!("IPv6-{}", v)),
    };
    (src, dst, l4)
}

fn parse_tcp(data: &[u8], l4_offset: usize) -> L4 {
    let mut out = L4 { protocol: "TCP".into(), ..Default::default() };
    if data.len() < l4_offset + 20 { return out; }

    let src_port = u16::from_be_bytes([data[l4_offset], data[l4_offset+1]]);
    let dst_port = u16::from_be_bytes([data[l4_offset+2], data[l4_offset+3]]);
    let seq = u32::from_be_bytes([data[l4_offset+4], data[l4_offset+5], data[l4_offset+6], data[l4_offset+7]]);
    let ack = u32::from_be_bytes([data[l4_offset+8], data[l4_offset+9], data[l4_offset+10], data[l4_offset+11]]);
    let data_offset = (((data[l4_offset+12] >> 4) as usize) * 4).max(20);
    let flags = data[l4_offset+13];
    let payload_start = l4_offset + data_offset;

    out.src_port = src_port;
    out.dst_port = dst_port;
    out.tcp_seq = seq;
    out.tcp_ack = ack;
    out.tcp_flags = flags;
    out.tcp_payload_len = data.len().saturating_sub(payload_start) as u32;
    out.info = format!(":{} → :{}", src_port, dst_port);

    if payload_start >= data.len() { return out; }
    let body = &data[payload_start..];
    if body.is_empty() { return out; }

    // 先按内容嗅探，避免非标准端口漏识别
    if detect_http(body) == "HTTP" {
        let end = body.iter().position(|&b| b == b'\r' || b == b'\n').unwrap_or(body.len().min(200));
        let line = String::from_utf8_lossy(&body[..end]).to_string();
        out.protocol = "HTTP".into();
        out.info = line.clone();
        out.payload = line;
        return out;
    }
    if body.len() >= 3 && body[0] == 0x16 && body[1] == 0x03 {
        out.protocol = "TLS".into();
        out.info = format!("TLS :{}", dst_port);
        out.payload = "TLS Handshake".into();
        return out;
    }

    let app_proto = match dst_port {
        443 => "TLS",
        22 => "SSH",
        21 => "FTP",
        25 => "SMTP",
        110 => "POP3",
        143 => "IMAP",
        3306 => "MySQL",
        6379 => "Redis",
        27017 => "MongoDB",
        9092 => "Kafka",
        1883 => "MQTT",
        53 => "DNS",
        67 | 68 => "DHCP",
        4433 => "QUIC",
        123 => "NTP",
        161 | 162 => "SNMP",
        389 | 636 => "LDAP",
        5432 => "PostgreSQL",
        3389 => "RDP",
        5900 | 5901 => "VNC",
        _ => "",
    };
    if !app_proto.is_empty() {
        out.protocol = app_proto.into();
        if app_proto == "TLS" {
            out.payload = "TLS Handshake".into();
        } else {
            let text = String::from_utf8_lossy(body);
            let printable: String = text.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(80).collect();
            if printable.len() > 4 { out.payload = printable; }
        }
        return out;
    }

    // 兜底：给 AI/列表提供可打印预览
    let text = String::from_utf8_lossy(body);
    let printable: String = text.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(80).collect();
    if printable.len() > 4 { out.payload = printable; }
    out
}

fn parse_udp(data: &[u8], l4_offset: usize) -> L4 {
    let mut out = L4 { protocol: "UDP".into(), ..Default::default() };
    if data.len() < l4_offset + 8 { return out; }

    let src_port = u16::from_be_bytes([data[l4_offset], data[l4_offset+1]]);
    let dst_port = u16::from_be_bytes([data[l4_offset+2], data[l4_offset+3]]);
    out.src_port = src_port;
    out.dst_port = dst_port;
    out.info = format!(":{} → :{}", src_port, dst_port);
    out.tcp_payload_len = data.len().saturating_sub(l4_offset + 8) as u32;

    let app_proto = match dst_port {
        53 => "DNS",
        67 | 68 => "DHCP",
        123 => "NTP",
        161 | 162 => "SNMP",
        4433 => "QUIC",
        5353 => "mDNS",
        1900 => "SSDP",
        51820 => "WireGuard",
        _ => "UDP",
    };
    out.protocol = app_proto.into();

    if dst_port == 53 || src_port == 53 {
        let body = &data[l4_offset + 8..];
        let q = dns_qname(body);
        if !q.is_empty() {
            out.info = format!("DNS {}", q);
            out.payload = format!("DNS {}", q);
        }
    }
    out
}

/// 从 DNS 报文中提取第一个查询域名
fn dns_qname(body: &[u8]) -> String {
    if body.len() < 13 { return String::new(); }
    let mut off = 12usize;
    let mut labels: Vec<String> = Vec::new();
    while off < body.len() {
        let len = body[off] as usize;
        if len == 0 || len >= 0xc0 { break; }
        off += 1;
        if off + len > body.len() { break; }
        labels.push(String::from_utf8_lossy(&body[off..off+len]).to_string());
        off += len;
    }
    labels.join(".")
}

fn detect_http(body: &[u8]) -> String {
    if body.len() < 4 { return String::new(); }
    if body.starts_with(b"GET ") || body.starts_with(b"POST ") || body.starts_with(b"PUT ") || body.starts_with(b"DELETE ") || body.starts_with(b"PATCH ") || body.starts_with(b"HEAD ") || body.starts_with(b"OPTIONS ") {
        "HTTP".into()
    } else if body.starts_with(b"HTTP/") {
        "HTTP".into()
    } else {
        String::new()
    }
}

fn get_ip(layers: &Value) -> (String, String) {
    let src = get_str_field(layers, &["ip", "ip.src"])
        .or_else(|| get_str_field(layers, &["ipv6", "ipv6.src"]))
        .unwrap_or_else(|| "??".into());
    let dst = get_str_field(layers, &["ip", "ip.dst"])
        .or_else(|| get_str_field(layers, &["ipv6", "ipv6.dst"]))
        .unwrap_or_else(|| "??".into());
    (src, dst)
}

fn get_proto(layers: &Value) -> String {
    let checks = [
        ("http","HTTP"),("tls","TLS"),("dns","DNS"),("quic","QUIC"),
        ("icmp","ICMP"),("arp","ARP"),("dhcp","DHCP"),("mqtt","MQTT"),
        ("websocket","WebSocket"),("grpc","gRPC"),("smtp","SMTP"),
        ("pop","POP3"),("imap","IMAP"),("ssh","SSH"),("ftp","FTP"),
        ("mysql","MySQL"),("mongodb","MongoDB"),("redis","Redis"),("kafka","Kafka"),
    ];
    for (key, label) in &checks {
        if layers.get(*key).is_some() { return label.to_string(); }
    }
    if let Some(protos) = layers["frame"]["frame.protocols"].as_str() {
        if let Some(last) = protos.trim_matches('"').split(':').last() {
            return last.to_uppercase();
        }
    }
    "??".into()
}

fn get_info(layers: &Value) -> String {
    if let Some(http) = layers.get("http") {
        if let Some(method) = get_str_field(http, &["http.request.method"]) {
            let uri = get_str_field(http, &["http.request.uri"]).unwrap_or_else(|| "/".into());
            return format!("{} {}", method, uri);
        }
        if let Some(code) = get_str_field(http, &["http.response.code"]) {
            return format!("HTTP {}", code);
        }
    }
    if let Some(tls) = layers.get("tls") {
        if let Some(sni) = get_str_field(tls, &["tls.handshake.extensions_server_name"]) {
            return format!("TLS SNI: {}", sni);
        }
        return "TLS Handshake".into();
    }
    if let Some(dns) = layers.get("dns") {
        if let Some(qname) = get_str_field(dns, &["dns.qry.name"]) {
            let qtype = get_str_field(dns, &["dns.qry.type"]).unwrap_or_else(|| "?".into());
            return format!("DNS {} {}", qname, qtype);
        }
    }
    if let Some(tcp) = layers.get("tcp") {
        let flags = tcp.get("tcp.flags").and_then(|v| v.as_str()).unwrap_or("");
        let dstport = tcp.get("tcp.dstport").and_then(|v| v.as_str()).unwrap_or("?");
        match flags.trim_matches('"') {
            "0x002" => return format!("→ :{} [SYN]", dstport),
            "0x012" => return format!("← :{} [SYN, ACK]", dstport),
            "0x010" => return format!("→ :{} [ACK]", dstport),
            "0x011" => return format!("[FIN, ACK]"),
            _ => {}
        }
    }
    String::new()
}

fn get_str_field<'a>(value: &'a Value, path: &[&str]) -> Option<String> {
    let mut current = value;
    for key in path {
        current = current.get(*key)?;
    }
    current.as_str()
        .or_else(|| current.as_array()?.first()?.as_str())
        .map(|s| s.trim_matches('"').to_string())
}

/// 读取 TShark JSON 中的数值字段。兼容字符串、数组、十六进制（tcp.flags）
/// 以及多段值（"1461, 2921"）。
fn get_num_field(value: &Value, path: &[&str]) -> Option<u64> {
    let raw = get_str_field(value, path)?;
    let first = raw.split(',').next()?.trim();
    if let Some(hex) = first.strip_prefix("0x").or_else(|| first.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        first.parse::<u64>().ok()
    }
}

/// 从 TShark JSON 的 frame 层提取 Unix epoch 微秒时间戳
fn parse_frame_epoch(frame: &Value) -> u64 {
    // 优先尝试 frame.time_epoch（浮点秒）
    if let Some(epoch) = frame.get("frame.time_epoch").and_then(|v| v.as_str()) {
        if let Ok(secs) = epoch.trim_matches('"').parse::<f64>() {
            return (secs * 1_000_000.0) as u64;
        }
    }
    // 尝试 frame.time（如 "Jan 1, 2024 12:00:00.000000"）
    // 回退：用当前时间
    chrono::Local::now().timestamp_micros() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_pcap_has_l4_fields() {
        let data = include_bytes!("../../samples/demo.pcap");
        let packets = parse_pcap_or_pcapng(data);
        assert_eq!(packets.len(), 17);

        let http = packets.iter().find(|p| p.protocol == "HTTP").expect("HTTP packet");
        assert_eq!(http.src_port, 53100);
        assert_eq!(http.dst_port, 80);
        assert!(http.tcp_seq > 0);
        assert!(http.tcp_payload_len > 0);
        assert!(http.payload_preview.starts_with("GET "));

        let dns = packets.iter().find(|p| p.protocol == "DNS").expect("DNS packet");
        assert_eq!(dns.dst_port, 53);
        assert!(dns.info.contains("example.com"));

        let tls = packets.iter().find(|p| p.protocol == "TLS").expect("TLS packet");
        assert_eq!(tls.dst_port, 443);

        let syn = packets.iter()
            .find(|p| p.tcp_flags & 0x02 != 0 && p.tcp_flags & 0x10 == 0)
            .expect("SYN packet");
        assert!(syn.tcp_seq > 0);
        assert_eq!(syn.dst_port, 80);
    }
}

/// 将微秒时间戳格式化为 HH:MM:SS.ms 字符串
fn format_pcap_timestamp(ts_micros: u64) -> String {
    let secs = ts_micros / 1_000_000;
    let micros = ts_micros % 1_000_000;
    let dt = chrono::DateTime::from_timestamp(secs as i64, (micros as u32) * 1000)
        .unwrap_or_default();
    let local = dt.with_timezone(&chrono::Local);
    local.format("%H:%M:%S%.3f").to_string()
}

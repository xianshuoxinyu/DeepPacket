use serde::Serialize;
use std::collections::{HashMap, HashSet};
use crate::capture::Packet;

// 部分字段当前仅用于内部计算，保留供后续扩展
/// TCP 会话重组后的流信息
#[derive(Debug, Clone, Serialize)]
pub struct TcpFlow {
    pub src: String,
    pub src_port: u16,
    pub dst: String,
    pub dst_port: u16,
    pub packets: usize,
    pub bytes: u64,
    pub start_ts: String,
    pub end_ts: String,
    pub syn: bool,
    pub fin: bool,
    pub rst: bool,
    pub http_method: Option<String>,
    pub http_path: Option<String>,
    pub http_status: Option<u16>,
    pub http_ua: Option<String>,
    pub tls_sni: Option<String>,
    pub dns_query: Option<String>,
    pub dns_response_code: Option<String>,
}

/// 深度分析结果
#[derive(Debug, Clone, Serialize)]
pub struct DeepAnalytics {
    pub flows: Vec<TcpFlow>,
    pub top_flows_by_bytes: Vec<(String, u64)>,
    pub time_series: Vec<(String, usize)>,  // 每分钟包数
    pub burst_periods: Vec<String>,          // 突发时段描述
    pub http_requests: Vec<(String, String, String)>,  // (method, path, host)
    pub dns_stats: Vec<(String, String, usize)>,       // (domain, response_code, count)
    pub tls_domains: Vec<(String, usize)>,              // (sni, count)
    pub top_user_agents: Vec<(String, usize)>,
    pub unique_dst_ports: Vec<(String, usize)>,  // (ip, port_count) 端口扫描检测
    // 新增：TCP 性能指标
    pub retransmit_count: usize,
    pub retransmit_rate: f64,
    pub syn_count: usize,
    pub rst_count: usize,
    pub tcp_handshakes: Vec<(String, String, String)>,  // (src:port, dst:port, duration_ms)
}

pub fn analyze(packets: &[Packet]) -> DeepAnalytics {
    let mut flows: Vec<TcpFlow> = Vec::new();
    let mut flow_map: HashMap<(String, u16, String, u16), usize> = HashMap::new();
    let mut time_buckets: HashMap<String, usize> = HashMap::new();
    let mut http_reqs: Vec<(String, String, String)> = Vec::new();
    let mut dns_map: HashMap<(String, String), usize> = HashMap::new();
    let mut tls_sni_map: HashMap<String, usize> = HashMap::new();
    let mut ua_map: HashMap<String, usize> = HashMap::new();
    let mut port_scan_map: HashMap<String, HashSet<u16>> = HashMap::new();

    // TCP 性能指标
    let mut retransmit_count = 0usize;
    let mut syn_count = 0usize;
    let mut rst_count = 0usize;
    // RTT 检测：追踪 SYN->SYN-ACK 对
    let mut syn_packets: HashMap<(String, u16, String, u16), &Packet> = HashMap::new(); // (src,sp,dst,dp) -> SYN pkt
    let mut tcp_handshakes: Vec<(String, String, String)> = Vec::new();
    // 重传检测：追踪每个流的 seq 集合
    let mut flow_seqs: HashMap<(String, u16, String, u16), HashSet<u32>> = HashMap::new();

    for pkt in packets {
        // TCP 性能统计
        if pkt.protocol == "TCP" {
            let flow_key = (pkt.src.clone(), pkt.src_port, pkt.dst.clone(), pkt.dst_port);
            let rev_key = (pkt.dst.clone(), pkt.dst_port, pkt.src.clone(), pkt.src_port);

            // 统计 flags
            if pkt.tcp_flags & 0x02 != 0 {
                syn_count += 1;
                // 如果没有 ACK，这是 SYN（非 SYN-ACK）
                if pkt.tcp_flags & 0x10 == 0 {
                    syn_packets.insert(flow_key.clone(), pkt);
                }
            }
            if pkt.tcp_flags & 0x01 != 0 { /* FIN */ }
            if pkt.tcp_flags & 0x04 != 0 { rst_count += 1; }

            // RTT 计算：SYN-ACK 到达时计算与对应 SYN 的时间差
            if pkt.tcp_flags & 0x12 == 0x12 { // SYN+ACK
                if let Some(syn_pkt) = syn_packets.get(&rev_key) {
                    if let (Ok(st), Ok(et)) = (parse_timestamp(&syn_pkt.timestamp), parse_timestamp(&pkt.timestamp)) {
                        let diff_ms = (et - st).as_millis();
                        let duration = format!("{} ms", diff_ms);
                        tcp_handshakes.push((
                            format!("{}:{}", syn_pkt.src, syn_pkt.src_port),
                            format!("{}:{}", pkt.dst, pkt.dst_port),
                            duration,
                        ));
                    }
                }
            }

            // 重传检测：相同 flow 内相同 seq 出现多次
            let seq_set = flow_seqs.entry(flow_key.clone()).or_insert_with(HashSet::new);
            if pkt.tcp_payload_len > 0 {
                if !seq_set.insert(pkt.tcp_seq) {
                    retransmit_count += 1; // 重复 seq = 重传
                }
            }
        }

        // 时间桶（按分钟）
        if !pkt.timestamp.is_empty() {
            let bucket = if pkt.timestamp.len() >= 5 {
                pkt.timestamp[..5].to_string()
            } else {
                pkt.timestamp.clone()
            };
            *time_buckets.entry(bucket).or_insert(0) += 1;
        }

        if pkt.protocol == "TCP" || pkt.protocol == "TLS" || pkt.protocol == "HTTP" {
            let key = (pkt.src.clone(), pkt.src_port, pkt.dst.clone(), pkt.dst_port);
            let rev_key = (pkt.dst.clone(), pkt.dst_port, pkt.src.clone(), pkt.src_port);

            if let Some(&idx) = flow_map.get(&key) {
                let f = &mut flows[idx];
                f.packets += 1;
                f.bytes += pkt.length as u64;
                f.end_ts = pkt.timestamp.clone();
            } else if let Some(&idx) = flow_map.get(&rev_key) {
                let f = &mut flows[idx];
                f.packets += 1;
                f.bytes += pkt.length as u64;
                f.end_ts = pkt.timestamp.clone();
            } else {
                let idx = flows.len();
                flow_map.insert(key.clone(), idx);
                flows.push(TcpFlow {
                    src: pkt.src.clone(),
                    src_port: pkt.src_port,
                    dst: pkt.dst.clone(),
                    dst_port: pkt.dst_port,
                    packets: 1,
                    bytes: pkt.length as u64,
                    start_ts: pkt.timestamp.clone(),
                    end_ts: pkt.timestamp.clone(),
                    syn: false,
                    fin: false,
                    rst: false,
                    http_method: None,
                    http_path: None,
                    http_status: None,
                    http_ua: None,
                    tls_sni: None,
                    dns_query: None,
                    dns_response_code: None,
                });
            }

            // 端口扫描跟踪
            port_scan_map.entry(pkt.src.clone()).or_default().insert(pkt.dst_port);

            // 从 info/payload 提取应用层信息
            let info = &pkt.info;
            let payload = &pkt.payload_preview;

            if info.contains("TLS SNI:") {
                if let Some(sni) = info.split("TLS SNI:").nth(1) {
                    let sni = sni.trim().trim_start_matches(':').trim().to_string();
                    *tls_sni_map.entry(sni.clone()).or_insert(0) += 1;
                    if let Some(idx) = flows.last_mut() {
                        idx.tls_sni = Some(sni);
                    }
                }
            } else if info.starts_with("TLS :") {
                // 只有端口，无 SNI
            } else if info.starts_with("GET ") || info.starts_with("POST ") || info.starts_with("PUT ") || info.starts_with("DELETE ") || info.starts_with("PATCH ") {
                let parts: Vec<&str> = info.splitn(2, ' ').collect();
                if parts.len() == 2 {
                    let method = parts[0].to_string();
                    let rest = parts[1];
                    let path: String = rest.split(':').next().unwrap_or(rest).trim().to_string();
                    http_reqs.push((method.clone(), path.clone(), pkt.dst.clone()));

                    // 提取 User-Agent
                    let ua = extract_ua(payload);
                    if let Some(ua_str) = ua {
                        *ua_map.entry(ua_str).or_insert(0) += 1;
                    }

                    if let Some(idx) = flows.last_mut() {
                        idx.http_method = Some(method);
                        idx.http_path = Some(path);
                    }
                }
            } else if info.starts_with("HTTP Response:") || info.starts_with("HTTP/") {
                // 提取状态码
                let status = info.split(' ').filter_map(|s| s.parse::<u16>().ok()).next();
                if let Some(code) = status {
                    if let Some(idx) = flows.last_mut() {
                        idx.http_status = Some(code);
                    }
                }
            } else if info.starts_with("DNS ") {
                let domain = info[4..].trim().to_string();
                *dns_map.entry((domain.clone(), "OK".into())).or_insert(0) += 1;
                if let Some(idx) = flows.last_mut() {
                    idx.dns_query = Some(domain);
                }
            }
        } else if pkt.protocol == "UDP" {
            let port_key = (pkt.src.clone(), pkt.src_port, pkt.dst.clone(), pkt.dst_port);
            flow_map.entry(port_key).or_insert(flows.len());
            port_scan_map.entry(pkt.src.clone()).or_default().insert(pkt.dst_port);

            // DNS over UDP
            let payload = &pkt.payload_preview;
            if (pkt.dst_port == 53 || pkt.src_port == 53) && payload.starts_with("DNS ") {
                let domain = payload[4..].trim().to_string();
                *dns_map.entry((domain.clone(), "OK".into())).or_insert(0) += 1;
            }
        }
    }

    // 按字节数排序流
    let mut flows_sorted: Vec<_> = flows.iter().map(|f| {
        let label = format!("{}:{} -> {}:{} ({} 包, {} bytes)", f.src, f.src_port, f.dst, f.dst_port, f.packets, f.bytes);
        (label, f.bytes)
    }).collect();
    flows_sorted.sort_by(|a, b| b.1.cmp(&a.1));
    flows_sorted.truncate(10);

    // 时间序列
    let mut time_vec: Vec<_> = time_buckets.into_iter().collect();
    time_vec.sort_by(|a, b| a.0.cmp(&b.0));

    // 突发检测（一个时间桶包数 > 平均 2 倍）
    let burst_periods = detect_bursts(&time_vec);

    // DNS 统计
    let mut dns_stats: Vec<_> = dns_map.into_iter().map(|((d, c), n)| (d, c, n)).collect();
    dns_stats.sort_by(|a, b| b.2.cmp(&a.2));
    dns_stats.truncate(10);

    // TLS SNI 排序
    let mut tls_domains: Vec<_> = tls_sni_map.into_iter().collect();
    tls_domains.sort_by(|a, b| b.1.cmp(&a.1));

    // UA 排序
    let mut top_user_agents: Vec<_> = ua_map.into_iter().collect();
    top_user_agents.sort_by(|a, b| b.1.cmp(&a.1));
    top_user_agents.truncate(5);

    // 端口扫描检测
    let mut unique_dst_ports: Vec<_> = port_scan_map.into_iter()
        .map(|(ip, ports)| (ip, ports.len()))
        .filter(|(_, count)| *count > 10)
        .collect();
    unique_dst_ports.sort_by(|a, b| b.1.cmp(&a.1));

    let total_tcp = syn_count + rst_count + 1;
    let retransmit_rate = if total_tcp > 0 { retransmit_count as f64 / total_tcp as f64 * 100.0 } else { 0.0 };

    DeepAnalytics {
        flows,
        top_flows_by_bytes: flows_sorted,
        time_series: time_vec,
        burst_periods,
        http_requests: http_reqs,
        dns_stats,
        tls_domains,
        top_user_agents,
        unique_dst_ports,
        retransmit_count,
        retransmit_rate,
        syn_count,
        rst_count,
        tcp_handshakes,
    }
}

/// 解析时间戳 "HH:MM:SS.ms" -> Duration
fn parse_timestamp(ts: &str) -> Result<std::time::Duration, ()> {
    let parts: Vec<&str> = ts.split(':').collect();
    if parts.len() < 3 { return Err(()); }
    let h: u64 = parts[0].parse().map_err(|_| ())?;
    let m: u64 = parts[1].parse().map_err(|_| ())?;
    let sec_parts: Vec<&str> = parts[2].split('.').collect();
    let s: u64 = sec_parts[0].parse().map_err(|_| ())?;
    let ms: u64 = if sec_parts.len() > 1 { sec_parts[1].parse().unwrap_or(0) } else { 0 };
    Ok(std::time::Duration::from_millis(h * 3600000 + m * 60000 + s * 1000 + ms))
}

fn extract_ua(payload: &str) -> Option<String> {
    for line in payload.lines() {
        let l = line.trim();
        if l.to_lowercase().starts_with("user-agent:") {
            let ua = l[11..].trim().to_string();
            if !ua.is_empty() { return Some(ua); }
        }
    }
    None
}

fn detect_bursts(buckets: &[(String, usize)]) -> Vec<String> {
    if buckets.is_empty() { return vec![]; }
    let avg = buckets.iter().map(|(_, c)| c).sum::<usize>() as f64 / buckets.len() as f64;
    let mut bursts = Vec::new();
    for (ts, count) in buckets {
        if *count as f64 > avg * 2.0 && *count > 50 {
            bursts.push(format!("{}: {} 包 (均值 {:.0})", ts, count, avg));
        }
    }
    bursts.truncate(5);
    bursts
}

/// 生成供 AI prompt 使用的深度分析文本
pub fn to_prompt_text(analytics: &DeepAnalytics) -> String {
    let mut s = String::new();

    // TCP 性能指标
    s.push_str("## TCP 性能指标\n");
    s.push_str(&format!("  - SYN 包: {} | RST 包: {} | 重传: {} ({:.1}%)\n",
        analytics.syn_count, analytics.rst_count, analytics.retransmit_count, analytics.retransmit_rate));
    if !analytics.tcp_handshakes.is_empty() {
        s.push_str("  - TCP 握手耗时 (SYN→SYN-ACK):\n");
        for (src, dst, dur) in &analytics.tcp_handshakes {
            s.push_str(&format!("    {} → {}: {}\n", src, dst, dur));
        }
    }
    s.push('\n');

    if !analytics.http_requests.is_empty() {
        s.push_str("## HTTP 请求摘要\n");
        for (method, path, host) in &analytics.http_requests {
            s.push_str(&format!("  - {} {} (→ {})\n", method, path, host));
        }
        s.push('\n');
    }

    if !analytics.tls_domains.is_empty() {
        s.push_str("## TLS 域名访问\n");
        for (sni, count) in &analytics.tls_domains {
            s.push_str(&format!("  - {}: {} 次\n", sni, count));
        }
        s.push('\n');
    }

    if !analytics.dns_stats.is_empty() {
        s.push_str("## DNS 查询统计\n");
        for (domain, code, count) in &analytics.dns_stats {
            s.push_str(&format!("  - {} ({}): {} 次\n", domain, code, count));
        }
        s.push('\n');
    }

    if !analytics.top_user_agents.is_empty() {
        s.push_str("## User-Agent 统计\n");
        for (ua, count) in &analytics.top_user_agents {
            s.push_str(&format!("  - \"{}\": {} 次\n", ua, count));
        }
        s.push('\n');
    }

    if !analytics.burst_periods.is_empty() {
        s.push_str("## 流量突发时段\n");
        for b in &analytics.burst_periods {
            s.push_str(&format!("  - ⚡ {}\n", b));
        }
        s.push('\n');
    }

    if !analytics.unique_dst_ports.is_empty() {
        s.push_str("## 端口扫描检测\n");
        for (ip, count) in &analytics.unique_dst_ports {
            s.push_str(&format!("  - ⚠ {} 连接了 {} 个不同端口\n", ip, count));
        }
        s.push('\n');
    }

    if !analytics.top_flows_by_bytes.is_empty() {
        s.push_str("## 流量最大的连接 (Top 10 by bytes)\n");
        for (label, bytes) in &analytics.top_flows_by_bytes {
            s.push_str(&format!("  - {} ({:.1} KB)\n", label, *bytes as f64 / 1024.0));
        }
        s.push('\n');
    }

    s
}

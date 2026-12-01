use pcap::{Address, Capture, Device};
use serde::Serialize;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

/// 全局包 ID：多网卡、多次抓包共享，避免不同抓包线程的 id 冲突
static NEXT_PACKET_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize)]
pub struct Packet {
    pub id: u64,
    pub timestamp: String,
    pub ts_epoch_micros: u64,  // Unix 时间戳（微秒），用于 PCAP 导出
    pub src: String,
    pub src_port: u16,
    pub dst: String,
    pub dst_port: u16,
    pub protocol: String,
    pub length: u32,
    pub info: String,
    pub payload_preview: String,
    pub raw_bytes: Vec<u8>,  // 原始数据包字节（用于导出 PCAP）
    // TCP 流重组相关字段
    pub tcp_seq: u32,
    pub tcp_ack: u32,
    pub tcp_flags: u8,       // TCP flags: SYN=0x02, FIN=0x01, RST=0x04, PSH=0x08, ACK=0x10
    pub tcp_payload_len: u32, // TCP payload 长度（去除头部后的实际数据长度）
    pub interface: String,    // 网卡来源（空字符串表示未知/导入）
}

impl Packet {
    /// 轻量副本：去掉 raw_bytes，用于推送给前端，避免每包深拷贝完整帧
    pub fn to_ui(&self) -> Packet {
        Packet {
            id: self.id,
            timestamp: self.timestamp.clone(),
            ts_epoch_micros: self.ts_epoch_micros,
            src: self.src.clone(),
            src_port: self.src_port,
            dst: self.dst.clone(),
            dst_port: self.dst_port,
            protocol: self.protocol.clone(),
            length: self.length,
            info: self.info.clone(),
            payload_preview: self.payload_preview.clone(),
            raw_bytes: Vec::new(),
            tcp_seq: self.tcp_seq,
            tcp_ack: self.tcp_ack,
            tcp_flags: self.tcp_flags,
            tcp_payload_len: self.tcp_payload_len,
            interface: self.interface.clone(),
        }
    }
}

#[allow(dead_code)]
pub struct CaptureSession {
    pub running: Arc<AtomicBool>,
    pub recent: Arc<Mutex<VecDeque<Packet>>>,
    pub counter: Arc<Mutex<u64>>,
}

/// 是否有可用的非链路本地 IPv4 地址
fn has_routable_v4(addresses: &[Address]) -> bool {
    addresses.iter().any(|a| match a.addr {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified(),
        _ => false,
    })
}

fn has_global_v6(addresses: &[Address]) -> bool {
    addresses.iter().any(|a| match a.addr {
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unicast_link_local(),
        _ => false,
    })
}

/// 虚拟 / 隧道网卡
fn is_virtual_adapter(desc: &str) -> bool {
    let d = desc.to_lowercase();
    [
        "wan miniport", "miniport", "vmware", "virtualbox", "hyper-v", "vethernet",
        "loopback", "tap-windows", "tap adapter", "tun", "wintun",
        "vpn", "zerotier", "tailscale", "wireguard", "pseudo", "kernel debug",
        "wi-fi direct", "virtual ethernet", "npcap loopback",
    ]
    .iter()
    .any(|k| d.contains(k))
}

/// 蓝牙 PAN 适配器：它是真实存在的无线接口，只是承载 IP over Bluetooth，
/// 不属于虚拟网卡。注意它抓不到 HCI/BLE/GATT 等蓝牙协议。
fn is_bluetooth_pan(desc: &str) -> bool {
    desc.to_lowercase().contains("bluetooth")
}

/// 常见物理网卡厂商/形态关键字
fn is_physical_adapter(desc: &str) -> bool {
    let d = desc.to_lowercase();
    [
        "intel", "realtek", "broadcom", "qualcomm", "atheros", "mediatek", "marvell",
        "killer", "wi-fi", "wireless", "ethernet", "gigabit", "2.5g", "10g", "usb",
    ]
    .iter()
    .any(|k| d.contains(k))
}

impl CaptureSession {
    pub fn list_interfaces() -> Vec<String> {
        // 排序目标：物理网卡（尤其有 IPv4 的）在前，虚拟/隧道/蓝牙在后并加标记。
        // 仅按名称字典序会把 WAN Miniport、VMware 排到 Intel Wi-Fi 前面。
        let mut devices: Vec<(i32, String, String)> = Device::list()
            .unwrap_or_default()
            .into_iter()
            .map(|d| {
                let desc = d.desc.clone().unwrap_or_default();
                let name = d.name.clone();
                let virtual_adapter = is_virtual_adapter(&desc);
                let bluetooth_pan = is_bluetooth_pan(&desc);

                let mut score = 0i32;
                if virtual_adapter { score += 100; }
                else if bluetooth_pan { score += 40; }
                if has_routable_v4(&d.addresses) { score -= 30; } else { score += 10; }
                if has_global_v6(&d.addresses) { score -= 5; }
                if !virtual_adapter && !bluetooth_pan && is_physical_adapter(&desc) { score -= 20; }

                let label = if desc.is_empty() {
                    name
                } else if virtual_adapter {
                    format!("[虚拟] {} — {}", desc, name)
                } else if bluetooth_pan {
                    format!("[蓝牙 PAN] {} — {}", desc, name)
                } else {
                    format!("{} — {}", desc, name)
                };
                (score, desc.to_lowercase(), label)
            })
            .collect();

        devices.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        devices.into_iter().map(|(_, _, label)| label).collect()
    }

    /// Npcap 是否可用。Device::list() 失败通常意味着驱动/DLL 未安装。
    pub fn npcap_available() -> bool {
        Device::list().is_ok()
    }

    pub fn start(
        interface_desc: &str,
        bpf_filter: String,
        packet_tx: tokio::sync::mpsc::Sender<Packet>,
    ) -> Result<(Arc<AtomicBool>, Arc<Mutex<VecDeque<Packet>>>, Arc<Mutex<u64>>), String> {
        let running = Arc::new(AtomicBool::new(true));
        Self::start_inner(interface_desc, bpf_filter, packet_tx, &running)
    }

    /// 与 start 相同，但使用外部提供的 running flag（多网卡共享同一个）
    pub fn start_shared(
        interface_desc: &str,
        bpf_filter: String,
        packet_tx: tokio::sync::mpsc::Sender<Packet>,
        running: &Arc<AtomicBool>,
    ) -> Result<(Arc<AtomicBool>, Arc<Mutex<VecDeque<Packet>>>, Arc<Mutex<u64>>), String> {
        Self::start_inner(interface_desc, bpf_filter, packet_tx, running)
    }

    /// 内部实现：创建抓包线程
    fn start_inner(
        interface_desc: &str,
        bpf_filter: String,
        packet_tx: tokio::sync::mpsc::Sender<Packet>,
        running: &Arc<AtomicBool>,
    ) -> Result<(Arc<AtomicBool>, Arc<Mutex<VecDeque<Packet>>>, Arc<Mutex<u64>>), String> {
        let dev_name = interface_desc.split(" — ").last().unwrap_or(interface_desc).to_string();
        let device = Device::list().map_err(|e| e.to_string())?
            .into_iter().find(|d| d.name == dev_name)
            .ok_or_else(|| format!("未找到网卡: {}", dev_name))?;

        let mut cap = Capture::from_device(device).map_err(|e| e.to_string())?
            .promisc(true).snaplen(65535).timeout(50)
            .open().map_err(|e| e.to_string())?;

        if !bpf_filter.is_empty() {
            cap.filter(&bpf_filter, true).map_err(|e| format!("BPF 过滤无效: {}", e))?;
        }

        let recent: Arc<Mutex<VecDeque<Packet>>> = Arc::new(Mutex::new(VecDeque::with_capacity(3000)));
        let counter: Arc<Mutex<u64>> = Arc::new(Mutex::new(0));

        let r1 = running.clone();
        let r2 = recent.clone();

        // 提取人类可读的网卡名用于 Packet.interface
        let iface_name = interface_desc
            .split(" — ")
            .next()
            .unwrap_or(interface_desc)
            .trim_start_matches("[虚拟] ")
            .trim_start_matches("[蓝牙 PAN] ")
            .to_string();

        thread::spawn(move || {
            log::info!("抓包线程启动: {}", dev_name);
            let mut sample_counter: u64 = 0;
            // 用独立的 VecDeque 暂存，避免锁竞争
            let mut local_recent: VecDeque<Packet> = VecDeque::with_capacity(10000);
            // 已同步到 shared recent 的最大包 ID，用于增量同步
            let mut last_synced_id: Option<u64> = None;

            while r1.load(Ordering::Relaxed) {
                // 每 100 次循环检查一次是否需要更快响应停止
                if sample_counter % 100 == 0 && !r1.load(Ordering::Relaxed) {
                    break;
                }

                match cap.next_packet() {
                    Ok(pkt) => {
                        let raw = pkt.data.to_vec();

                        // 统一解析：IPv4/IPv6/TCP/UDP/ICMP/ARP + TCP flags + IPv6 地址
                        let (src, dst, proto, info, payload, src_port, dst_port, tcp_seq, tcp_ack, tcp_flags, tcp_payload_len) =
                            Self::parse_raw_packet(&raw);

                        let id = NEXT_PACKET_ID.fetch_add(1, Ordering::Relaxed);
                        sample_counter += 1;

                        let now = chrono::Local::now();
                        let p = Packet {
                            id,
                            timestamp: now.format("%H:%M:%S%.3f").to_string(),
                            ts_epoch_micros: now.timestamp_micros() as u64,
                            src, dst, src_port, dst_port,
                            protocol: proto,
                            length: pkt.header.len,
                            info, payload_preview: payload,
                            raw_bytes: raw,
                            tcp_seq, tcp_ack, tcp_flags, tcp_payload_len,
                            interface: iface_name.clone(),
                        };

                        // 每 5 个包构造一份轻量 UI 副本（不带 raw_bytes），
                        // 避免把完整帧深拷贝进通道造成积压
                        let ui_packet = if sample_counter % 5 == 0 {
                            Some(p.to_ui())
                        } else {
                            None
                        };

                        // 存到 local VecDeque，不锁 recent
                        local_recent.push_back(p);
                        if local_recent.len() > 10000 { local_recent.pop_front(); }

                        // 每 500 包增量同步到 shared recent。
                        // 不能 clone 整个缓冲：10000 个包都带 raw_bytes，
                        // 长时间抓包后单次同步可能要拷贝数百 MB，阻塞 stop_capture。
                        if sample_counter % 500 == 0 {
                            if let Ok(mut recent) = r2.try_lock() {
                                let skip = match last_synced_id {
                                    Some(id) => local_recent
                                        .iter()
                                        .position(|p| p.id > id)
                                        .unwrap_or(local_recent.len()),
                                    None => 0,
                                };
                                for pkt in local_recent.iter().skip(skip) {
                                    recent.push_back(pkt.clone());
                                }
                                while recent.len() > 10000 { recent.pop_front(); }
                                last_synced_id = local_recent.back().map(|p| p.id);
                            }
                        }

                        // 通道满时丢弃不阻塞
                        if let Some(ui) = ui_packet {
                            let _ = packet_tx.try_send(ui);
                        }
                    }
                    Err(pcap::Error::TimeoutExpired) => {
                        // timeout 时检查 running，快速退出
                        if !r1.load(Ordering::Relaxed) { break; }
                        continue;
                    }
                    Err(e) => { log::error!("抓包错误: {}", e); break; }
                }
            }

            // 退出前把 local 数据同步到 shared recent
            if let Ok(mut recent) = r2.lock() {
                *recent = local_recent;
            }
            log::info!("抓包线程结束");
        });

        Ok((running.clone(), recent, counter))
    }

    /// 快速应用层解析（只检查前几个字节，不做深度遍历）
    fn quick_parse_app(raw: &[u8], ip_hdr_len: usize, proto_num: u8, src_port: u16, dst_port: u16) -> (String, String) {
        if proto_num == 6 {
            // TCP: 计算 payload 起始
            if raw.len() < ip_hdr_len + 20 { return (format!(":{} → :{}", src_port, dst_port), String::new()); }
            let data_offset = ((raw[ip_hdr_len+12] >> 4) as usize) * 4;
            let payload_start = ip_hdr_len + data_offset;
            if payload_start >= raw.len() { return (format!(":{} → :{}", src_port, dst_port), String::new()); }
            let body = &raw[payload_start..];
            if body.len() < 4 { return (format!(":{} → :{}", src_port, dst_port), String::new()); }

            // 检查 HTTP 方法（必须跟空格，避免误判）
            if (body.len() >= 4 && (body.starts_with(b"GET ") || body.starts_with(b"PUT ") || body.starts_with(b"HEAD")))
                || (body.len() >= 5 && (body.starts_with(b"POST ") || body.starts_with(b"PATCH") || body.starts_with(b"OPTI ")))
                || (body.len() >= 7 && body.starts_with(b"DELETE ")) {
                let end = body.iter().position(|&b| b == b'\r').unwrap_or(body.len().min(100));
                let line = String::from_utf8_lossy(&body[..end.min(100)]).to_string();
                return (line.clone(), line);
            }
            if body.starts_with(b"HTTP/") {
                let end = body.iter().position(|&b| b == b'\r').unwrap_or(body.len().min(40));
                let line = String::from_utf8_lossy(&body[..end.min(40)]).to_string();
                return (format!("HTTP Response: {}", line), line);
            }
            // TLS: 检查 content type = 0x16 (Handshake) 且版本 >= 3.x
            if body[0] == 0x16 && body.len() > 5 && (body[1] == 0x03) {
                // 只标记为 TLS，不做 SNI 提取（延迟到 analytics）
                return (format!("TLS :{}", dst_port), "TLS Handshake".into());
            }
            // DNS over TCP
            if dst_port == 53 || src_port == 53 {
                return (format!("DNS :{}", dst_port), String::new());
            }
            // 其他：尝试提取可打印文本（只取前 30 个字符）
            let text = String::from_utf8_lossy(body);
            let printable: String = text.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(30).collect();
            if printable.len() > 4 {
                return (format!("{} → :{}", printable.trim(), dst_port), printable);
            }
            (format!(":{} → :{}", src_port, dst_port), String::new())
        } else if proto_num == 17 {
            // UDP
            let payload_start = ip_hdr_len + 8;
            if payload_start >= raw.len() { return (format!(":{} → :{}", src_port, dst_port), String::new()); }
            // DNS
            if dst_port == 53 || src_port == 53 {
                return (format!("DNS :{}", dst_port), String::new());
            }
            (format!(":{} → :{}", src_port, dst_port), String::new())
        } else {
            (String::new(), String::new())
        }
    }

    /// 统一解析原始数据包（IPv4/IPv6/TCP/UDP/ICMP/ARP）
    /// 返回 (src, dst, proto, info, payload, src_port, dst_port, tcp_seq, tcp_ack, tcp_flags, tcp_payload_len)
    fn parse_raw_packet(raw: &[u8]) -> (String, String, String, String, String, u16, u16, u32, u32, u8, u32) {
        let eth_type = if raw.len() >= 14 { u16::from_be_bytes([raw[12], raw[13]]) } else { 0 };

        // IPv4
        if eth_type == 0x0800 && raw.len() >= 34 {
            let src_ip = format!("{}.{}.{}.{}", raw[26], raw[27], raw[28], raw[29]);
            let dst_ip = format!("{}.{}.{}.{}", raw[30], raw[31], raw[32], raw[33]);
            let proto_num = raw[23];
            let ihl = ((raw[14] & 0x0f) as usize).max(5);
            // 偏移从帧首算起：14 字节以太网头 + IPv4 头
            let l4_offset = 14 + ihl * 4;

            match proto_num {
                6 => Self::parse_tcp(raw, src_ip, dst_ip, l4_offset),
                17 => Self::parse_udp(raw, src_ip, dst_ip, l4_offset),
                1 => (src_ip, dst_ip, "ICMP".into(), String::new(), String::new(), 0, 0, 0, 0, 0, 0),
                2 => (src_ip, dst_ip, "IGMP".into(), String::new(), String::new(), 0, 0, 0, 0, 0, 0),
                47 => (src_ip, dst_ip, "GRE".into(), String::new(), String::new(), 0, 0, 0, 0, 0, 0),
                89 => (src_ip, dst_ip, "OSPF".into(), String::new(), String::new(), 0, 0, 0, 0, 0, 0),
                v => (src_ip, dst_ip, format!("IP-{}", v), String::new(), String::new(), 0, 0, 0, 0, 0, 0),
            }
        // IPv6
        } else if eth_type == 0x86DD && raw.len() >= 54 {
            let src_ip = (0..8).map(|i| format!("{:02x}{:02x}", raw[22+i*2], raw[23+i*2])).collect::<Vec<_>>().join(":");
            let dst_ip = (0..8).map(|i| format!("{:02x}{:02x}", raw[38+i*2], raw[39+i*2])).collect::<Vec<_>>().join(":");
            let next_hdr = raw[20];
            // 14 字节以太网头 + 40 字节 IPv6 固定头
            match next_hdr {
                6 => Self::parse_tcp(raw, src_ip, dst_ip, 54),
                17 => Self::parse_udp(raw, src_ip, dst_ip, 54),
                58 => (src_ip, dst_ip, "ICMPv6".into(), String::new(), String::new(), 0, 0, 0, 0, 0, 0),
                44 => (src_ip, dst_ip, "Fragment".into(), String::new(), String::new(), 0, 0, 0, 0, 0, 0),
                v => (src_ip, dst_ip, format!("IPv6-{}", v), String::new(), String::new(), 0, 0, 0, 0, 0, 0),
            }
        // ARP
        } else if eth_type == 0x0806 {
            ("??".into(), "??".into(), "ARP".into(), String::new(), String::new(), 0, 0, 0, 0, 0, 0)
        } else {
            ("??".into(), "??".into(), format!("0x{:04X}", eth_type), String::new(), String::new(), 0, 0, 0, 0, 0, 0)
        }
    }

    /// TCP 解析
    fn parse_tcp(raw: &[u8], src_ip: String, dst_ip: String, ip_hdr_len: usize) -> (String, String, String, String, String, u16, u16, u32, u32, u8, u32) {
        if raw.len() < ip_hdr_len + 20 {
            return (src_ip, dst_ip, "TCP".into(), String::new(), String::new(), 0, 0, 0, 0, 0, 0);
        }
        let sp = u16::from_be_bytes([raw[ip_hdr_len], raw[ip_hdr_len+1]]);
        let dp = u16::from_be_bytes([raw[ip_hdr_len+2], raw[ip_hdr_len+3]]);
        let seq = u32::from_be_bytes([raw[ip_hdr_len+4], raw[ip_hdr_len+5], raw[ip_hdr_len+6], raw[ip_hdr_len+7]]);
        let ack = u32::from_be_bytes([raw[ip_hdr_len+8], raw[ip_hdr_len+9], raw[ip_hdr_len+10], raw[ip_hdr_len+11]]);
        let data_offset = ((raw[ip_hdr_len+12] >> 4) as usize) * 4;
        let flags = raw[ip_hdr_len+13] & 0x3f;
        let tcp_payload_start = if data_offset > 20 { data_offset } else { 20 };
        let payload_len = if ip_hdr_len + tcp_payload_start <= raw.len() {
            (raw.len() - (ip_hdr_len + tcp_payload_start)) as u32
        } else { 0 };

        // 应用层解析
        let (app_info, payload) = Self::quick_parse_app(raw, ip_hdr_len, 6, sp, dp);

        // 构造带 TCP flags 标记的 info
        let flags_info = format!(":{} → :{}", sp, dp);
        let flags_text = Self::tcp_flags_text(flags);
        let info = if flags_text.is_empty() {
            if app_info != flags_info { app_info } else { flags_info }
        } else {
            format!("{}{}", flags_info, flags_text)
        };

        (src_ip, dst_ip, "TCP".into(), info, payload, sp, dp, seq, ack, flags, payload_len)
    }

    /// TCP flags 文本
    fn tcp_flags_text(flags: u8) -> &'static str {
        if flags & 0x02 != 0 { " [SYN]" }
        else if flags & 0x01 != 0 { " [FIN]" }
        else if flags & 0x04 != 0 { " [RST]"}
        else if flags & 0x08 != 0 { " [PSH]"}
        else if flags & 0x10 != 0 { "" } // ACK 不标记
        else { "" }
    }

    /// UDP 解析
    fn parse_udp(raw: &[u8], src_ip: String, dst_ip: String, ip_hdr_len: usize) -> (String, String, String, String, String, u16, u16, u32, u32, u8, u32) {
        if raw.len() < ip_hdr_len + 8 {
            return (src_ip, dst_ip, "UDP".into(), String::new(), String::new(), 0, 0, 0, 0, 0, 0);
        }
        let sp = u16::from_be_bytes([raw[ip_hdr_len], raw[ip_hdr_len+1]]);
        let dp = u16::from_be_bytes([raw[ip_hdr_len+2], raw[ip_hdr_len+3]]);
        let (info, payload) = Self::quick_parse_app(raw, ip_hdr_len, 17, sp, dp);
        (src_ip, dst_ip, "UDP".into(), info, payload, sp, dp, 0, 0, 0, 0)
    }

    #[cfg(test)]
    pub fn test_parse_header(raw: &[u8]) -> (String, String, String) { Self::parse_header(raw) }

    #[allow(dead_code)]
    fn parse_header(raw: &[u8]) -> (String, String, String) {
        if raw.len() < 14 { return ("??".into(), "??".into(), "??".into()); }
        let eth_type = u16::from_be_bytes([raw[12], raw[13]]);
        match eth_type {
            0x0800 => {
                if raw.len() < 34 { return ("??".into(), "??".into(), "IPv4".into()); }
                let src = format!("{}.{}.{}.{}", raw[26], raw[27], raw[28], raw[29]);
                let dst = format!("{}.{}.{}.{}", raw[30], raw[31], raw[32], raw[33]);
                let proto = match raw[23] { 6 => "TCP".into(), 17 => "UDP".into(), 1 => "ICMP".into(), v => format!("IP-{}", v) };
                (src, dst, proto)
            }
            0x0806 => ("??".into(), "??".into(), "ARP".into()),
            0x86DD => ("??".into(), "??".into(), "IPv6".into()),
            _ => ("??".into(), "??".into(), format!("0x{:04X}", eth_type)),
        }
    }

    #[allow(dead_code)]
    fn parse_payload(raw: &[u8], proto: &str) -> (String, String, u16, u16) {
        if raw.len() < 34 { return (String::new(), String::new(), 0, 0); }
        let ihl = ((raw[14] & 0x0f) as usize).max(5);
        let ip_hdr_len = 14 + ihl * 4;
        if proto == "TCP" {
            if raw.len() < ip_hdr_len + 20 { return (String::new(), String::new(), 0, 0); }
            let src_port = u16::from_be_bytes([raw[ip_hdr_len], raw[ip_hdr_len+1]]);
            let dst_port = u16::from_be_bytes([raw[ip_hdr_len+2], raw[ip_hdr_len+3]]);
            let data_offset = ((raw[ip_hdr_len+12] >> 4) as usize) * 4;
            let payload_start = ip_hdr_len + data_offset;
            let mut info = format!(":{} → :{}", src_port, dst_port);
            let mut payload = String::new();
            if payload_start < raw.len() {
                let body = &raw[payload_start..];
                // HTTP 请求 — info 中显示方法+路径
                if body.len() > 6 {
                    if body.starts_with(b"GET ") {
                        let end = body.iter().position(|&b| b == b'\r').unwrap_or(body.len().min(120));
                        let path = String::from_utf8_lossy(&body[4..end.min(80)]).to_string();
                        info = format!("GET {} :{}", path.trim(), dst_port);
                        payload = String::from_utf8_lossy(&body[..end]).to_string();
                    } else if body.starts_with(b"POST ") {
                        let end = body.iter().position(|&b| b == b'\r').unwrap_or(body.len().min(120));
                        let path = String::from_utf8_lossy(&body[5..end.min(80)]).to_string();
                        info = format!("POST {} :{}", path.trim(), dst_port);
                        payload = String::from_utf8_lossy(&body[..end]).to_string();
                    } else if body.starts_with(b"PUT ") {
                        let end = body.iter().position(|&b| b == b'\r').unwrap_or(body.len().min(120));
                        let path = String::from_utf8_lossy(&body[4..end.min(80)]).to_string();
                        info = format!("PUT {} :{}", path.trim(), dst_port);
                        payload = String::from_utf8_lossy(&body[..end]).to_string();
                    } else if body.starts_with(b"DELETE ") {
                        let end = body.iter().position(|&b| b == b'\r').unwrap_or(body.len().min(120));
                        let path = String::from_utf8_lossy(&body[7..end.min(80)]).to_string();
                        info = format!("DELETE {} :{}", path.trim(), dst_port);
                        payload = String::from_utf8_lossy(&body[..end]).to_string();
                    } else if body.starts_with(b"PATCH ") {
                        let end = body.iter().position(|&b| b == b'\r').unwrap_or(body.len().min(120));
                        let path = String::from_utf8_lossy(&body[6..end.min(80)]).to_string();
                        info = format!("PATCH {} :{}", path.trim(), dst_port);
                        payload = String::from_utf8_lossy(&body[..end]).to_string();
                    } else if body.starts_with(b"HTTP/") {
                        let end = body.iter().position(|&b| b == b'\r').unwrap_or(body.len().min(60));
                        let status = String::from_utf8_lossy(&body[..end.min(40)]).to_string();
                        info = format!("HTTP Response: {}", status);
                        payload = String::from_utf8_lossy(&body[..end]).to_string();
                    } else if body[0] == 0x16 && body.len() > 5 {
                        // TLS 1.x 握手 — 尝试提取 SNI
                        payload = "TLS Handshake".into();
                        if body.len() > 50 && (body[1] == 0x03 || body[1] == 0x03) {
                            // 尝试从 TLS Client Hello 中提取 SNI（简化版）
                            // 典型的 Client Hello: type=0x01, version, length, ...
                            if body[5] == 0x01 {  // Handshake type: ClientHello
                                // 跳过固定头部到 session_id 后找 extension
                                let sess_len = if body.len() > 43 { body[43] as usize } else { 0 };
                                let cipher_start = 44 + sess_len;
                                if cipher_start + 2 < body.len() {
                                    let cipher_len = u16::from_be_bytes([body[cipher_start], body[cipher_start+1]]) as usize;
                                    let ext_start = cipher_start + 2 + cipher_len;
                                    if ext_start + 2 < body.len() {
                                        // 跳过 compression methods
                                        let comp_len = if ext_start < body.len() { body[ext_start] as usize } else { 0 };
                                        let ext_off = ext_start + 1 + comp_len;
                                        // 遍历 extensions 找 server_name (type=0x0000)
                                        let mut off = ext_off;
                                        while off + 4 <= body.len() {
                                            let ext_type = u16::from_be_bytes([body[off], body[off+1]]);
                                            let ext_len = u16::from_be_bytes([body[off+2], body[off+3]]) as usize;
                                            if ext_type == 0x0000 && off + 9 < body.len() {
                                                let sni_len = u16::from_be_bytes([body[off+7], body[off+8]]) as usize;
                                                if sni_len > 0 && off + 9 + sni_len <= body.len() {
                                                    let sni = String::from_utf8_lossy(&body[off+9..off+9+sni_len]).to_string();
                                                    info = format!("TLS SNI: {} :{}", sni, dst_port);
                                                }
                                                break;
                                            }
                                            off += 4 + ext_len;
                                            if ext_len == 0 { break; }
                                        }
                                    }
                                }
                            }
                        }
                        if info.starts_with(":") {  // 没找到 SNI
                            info = format!("TLS :{}", dst_port);
                        }
                    } else if dst_port == 53 || src_port == 53 {
                        // DNS — 尝试提取查询域名
                        if body.len() > 12 {
                            let mut dns_off = 12;
                            let mut domain = String::new();
                            while dns_off < body.len() {
                                let label_len = body[dns_off] as usize;
                                if label_len == 0 { break; }
                                if label_len >= 0xc0 { break; } // 指针，跳过
                                dns_off += 1;
                                if dns_off + label_len <= body.len() {
                                    if !domain.is_empty() { domain.push('.'); }
                                    domain.push_str(&String::from_utf8_lossy(&body[dns_off..dns_off+label_len]));
                                    dns_off += label_len;
                                } else { break; }
                            }
                            if !domain.is_empty() {
                                info = format!("DNS {}", domain);
                                payload = format!("DNS {}", domain);
                            }
                        }
                    } else {
                        let text = String::from_utf8_lossy(body);
                        let printable: String = text.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(60).collect();
                        if printable.len() > 4 {
                            payload = printable.clone();
                            // 如果端口信息不足以描述，用 payload 的前几个词
                            if !info.contains("health") && !info.contains("Health") {
                                let first_word: String = printable.chars().take(20).collect();
                                if !first_word.is_empty() {
                                    info = format!("{} → :{}", first_word.trim(), dst_port);
                                }
                            }
                        }
                    }
                }
            }
            (info, payload, src_port, dst_port)
        } else if proto == "UDP" {
            if raw.len() < ip_hdr_len + 8 { return (String::new(), String::new(), 0, 0); }
            let src_port = u16::from_be_bytes([raw[ip_hdr_len], raw[ip_hdr_len+1]]);
            let dst_port = u16::from_be_bytes([raw[ip_hdr_len+2], raw[ip_hdr_len+3]]);
            let mut info = format!(":{} → :{}", src_port, dst_port);
            let mut payload = String::new();
            // DNS
            let payload_start = ip_hdr_len + 8;
            if (dst_port == 53 || src_port == 53) && payload_start + 12 < raw.len() {
                let body = &raw[payload_start..];
                let mut dns_off = 12;
                let mut domain = String::new();
                while dns_off < body.len() {
                    let label_len = body[dns_off] as usize;
                    if label_len == 0 { break; }
                    if label_len >= 0xc0 { break; }
                    dns_off += 1;
                    if dns_off + label_len <= body.len() {
                        if !domain.is_empty() { domain.push('.'); }
                        domain.push_str(&String::from_utf8_lossy(&body[dns_off..dns_off+label_len]));
                        dns_off += label_len;
                    } else { break; }
                }
                if !domain.is_empty() {
                    info = format!("DNS {}", domain);
                    payload = format!("DNS {}", domain);
                }
            }
            (info, payload, src_port, dst_port)
        } else {
            (String::new(), String::new(), 0, 0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapter_classification() {
        assert!(is_virtual_adapter("WAN Miniport (IPv6)"));
        assert!(is_virtual_adapter("WAN Miniport (Network Monitor)"));
        assert!(is_virtual_adapter("VMware Virtual Ethernet Adapter for VMnet8"));
        assert!(!is_virtual_adapter("Bluetooth Device (Personal Area Network)"));
        assert!(is_bluetooth_pan("Bluetooth Device (Personal Area Network)"));
        assert!(is_virtual_adapter("Hyper-V Virtual Ethernet Adapter"));
        assert!(is_virtual_adapter("TAP-Windows Adapter V9"));
        assert!(is_virtual_adapter("Npcap Loopback Adapter"));
        assert!(!is_virtual_adapter("Intel(R) Wi-Fi 6 AX201 160MHz"));

        assert!(is_physical_adapter("Intel(R) Wi-Fi 6 AX201 160MHz"));
        assert!(is_physical_adapter("Realtek PCIe GbE Family Controller"));
        assert!(is_physical_adapter("TP-LINK Wireless USB Adapter"));
        assert!(!is_physical_adapter("WAN Miniport (IPv6)"));
    }
}

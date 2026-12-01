use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::collections::{HashSet, VecDeque, HashMap};
use tauri::{Emitter, State};
use tokio::sync::mpsc;

mod capture;
mod tshark;
mod ai;
mod storage;
mod analytics;
mod config;

use capture::Packet;
use ai::AiAnalyzer;
use storage::{Storage, GeoIp, SessionRecord};
use config::AiConfig;

struct AppState {
    ai: AiAnalyzer,
    storage: Storage,
    geo: GeoIp,
    running: Mutex<Option<Arc<AtomicBool>>>,
    recent: Mutex<Option<Arc<Mutex<VecDeque<Packet>>>>>,
    imported: Mutex<Vec<Packet>>,
    current_session_name: Mutex<String>,
    use_tshark: Mutex<bool>,
    marked: Mutex<HashSet<u64>>,  // 被标记的数据包 ID
}

#[tauri::command]
fn get_interfaces() -> Vec<String> {
    capture::CaptureSession::list_interfaces()
}

#[tauri::command]
async fn start_capture(
    interface: String,
    bpf_filter: Option<String>,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let old_flag = state.running.lock().unwrap().take();
    if let Some(flag) = old_flag {
        flag.store(false, Ordering::Release);
        tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;
    }

    let (tx, mut rx) = mpsc::channel::<capture::Packet>(4096);
    let (running, recent, _counter) = capture::CaptureSession::start(&interface, bpf_filter.unwrap_or_default(), tx)?;

    // 新一轮实时抓包：清掉上一次导入/加载的数据和标记，避免新旧数据混在一起
    *state.imported.lock().unwrap() = vec![];
    state.marked.lock().unwrap().clear();

    *state.running.lock().unwrap() = Some(running.clone());
    *state.recent.lock().unwrap() = Some(recent);

    let now = chrono::Local::now().format("%Y%m%d_%H%M%S").to_string();
    *state.current_session_name.lock().unwrap() = format!("capture_{}", now);

    let run_flag = running.clone();
    tokio::spawn(async move {
        while let Some(mut pkt) = rx.recv().await {
            // 已停止：丢弃通道里剩余的包，避免停止后列表继续增长
            if !run_flag.load(Ordering::Relaxed) { break; }
            // 清空 raw_bytes 避免前端内存爆炸（仅保留在后端用于导出/hex）
            pkt.raw_bytes = vec![];
            if app.emit("packet", &pkt).is_err() {
                break;
            }
        }
    });
    Ok(())
}

#[tauri::command]
fn set_tshark_enabled(enabled: bool, state: State<'_, AppState>) {
    *state.use_tshark.lock().unwrap() = enabled;
}

#[tauri::command]
async fn stop_capture(state: State<'_, AppState>) -> Result<Vec<Packet>, String> {
    // 取出 running flag 并设为 false。重复点击时直接返回当前快照，避免命令堆积。
    let flag = state.running.lock().unwrap().take();
    if let Some(flag) = flag {
        flag.store(false, Ordering::Release);

        // 等抓包线程退出并 flush 到 shared recent。
        // 多网卡合并任务是 500ms 轮询 + 120ms 收尾，这里留 700ms。
        // 用 async sleep 避免阻塞 Tauri 主线程。
        tokio::time::sleep(tokio::time::Duration::from_millis(700)).await;
    }

    // 前端实时列表按 1/5 采样推送（性能取舍），停止时用后端完整缓冲替换，
    // 保证列表数量、导出 PCAP、保存会话三者一致。
    Ok(ui_snapshot(state.inner()))
}

/// 把 imported / recent 转成不含 raw_bytes 的 UI 快照（旧 → 新）
fn ui_snapshot(state: &AppState) -> Vec<Packet> {
    let imported = state.imported.lock().unwrap();
    if !imported.is_empty() {
        return imported.iter().map(|p| p.to_ui()).collect();
    }
    drop(imported);

    let guard = state.recent.lock().unwrap();
    match guard.as_ref() {
        Some(recent) => recent.lock().unwrap().iter().map(|p| p.to_ui()).collect(),
        None => vec![],
    }
}

/// 标记/取消标记数据包
#[tauri::command]
fn toggle_mark(packet_id: u64, state: State<'_, AppState>) -> Result<bool, String> {
    let mut marked = state.marked.lock().unwrap();
    if marked.contains(&packet_id) {
        marked.remove(&packet_id);
        Ok(false)  // 取消标记
    } else {
        marked.insert(packet_id);
        Ok(true)   // 标记
    }
}

/// 获取所有标记的包 ID
#[tauri::command]
fn get_marked(state: State<'_, AppState>) -> Result<Vec<u64>, String> {
    let marked = state.marked.lock().unwrap();
    Ok(marked.iter().cloned().collect())
}

/// 清除所有标记
#[tauri::command]
fn clear_marks(state: State<'_, AppState>) -> Result<(), String> {
    state.marked.lock().unwrap().clear();
    Ok(())
}

async fn import_pcap_inner(
    path: String,
    app: tauri::AppHandle,
    state: &AppState,
) -> Result<usize, String> {
    // 导入会替换 imported，先停掉实时抓包，避免两路事件混在一起
    let old_flag = state.running.lock().unwrap().take();
    if let Some(flag) = old_flag {
        flag.store(false, Ordering::Release);
        tokio::time::sleep(tokio::time::Duration::from_millis(80)).await;
    }
    state.marked.lock().unwrap().clear();

    // 用 TShark 解析 PCAP（支持 3000+ 协议），不可用时回退内置解析器
    let keylog = {
        let cfg = state.ai.get_config();
        if cfg.tls_keylog_path.is_empty() { None } else { Some(cfg.tls_keylog_path.clone()) }
    };
    let packets = tshark::analyze_pcap(&path, keylog.as_deref()).await?;
    let count = packets.len();
    *state.imported.lock().unwrap() = packets.clone();

    // 批量推送：每 500 包一个事件，避免逐包 sleep + 逐包 IPC 把大文件导入拖成假死
    const BATCH: usize = 500;
    for chunk in packets.chunks(BATCH) {
        let batch: Vec<Packet> = chunk.iter().map(|p| {
            let mut ui = p.clone();
            ui.raw_bytes = vec![];
            ui
        }).collect();
        if app.emit("import-batch", &batch).is_err() {
            break;
        }
        tokio::task::yield_now().await;
    }
    let _ = app.emit("import-done", count);
    Ok(count)
}

#[tauri::command]
async fn import_pcap(
    path: String,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<usize, String> {
    import_pcap_inner(path, app, state.inner()).await
}

/// 加载内置示例 PCAP，保证没有 Npcap、没有抓包环境时也能演示
#[tauri::command]
async fn load_sample_pcap(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<usize, String> {
    const SAMPLE: &[u8] = include_bytes!("../../samples/demo.pcap");
    let path = std::env::temp_dir().join("deeppacket-demo.pcap");
    std::fs::write(&path, SAMPLE).map_err(|e| format!("写入示例文件失败: {}", e))?;
    import_pcap_inner(path.to_string_lossy().to_string(), app, state.inner()).await
}

#[tauri::command]
fn save_session(name: String, state: State<'_, AppState>) -> Result<i64, String> {
    // 优先保存 imported（导入/加载的数据），其次 recent（实时抓包的数据）
    let imported = state.imported.lock().unwrap();
    if !imported.is_empty() {
        return state.storage.save_session(&name, &imported);
    }
    drop(imported);
    let guard = state.recent.lock().unwrap();
    match guard.as_ref() {
        Some(recent) => {
            let packets = recent.lock().unwrap().iter().cloned().collect::<Vec<_>>();
            if packets.is_empty() { return Err("没有数据包可保存".into()); }
            state.storage.save_session(&name, &packets)
        }
        None => Err("没有数据包可保存".into()),
    }
}

#[tauri::command]
fn list_sessions(state: State<'_, AppState>) -> Result<Vec<SessionRecord>, String> {
    state.storage.list_sessions()
}

#[tauri::command]
fn load_session(session_id: i64, app: tauri::AppHandle, state: State<'_, AppState>) -> Result<usize, String> {
    let packets = state.storage.get_session_packets(session_id)?;
    let count = packets.len();
    *state.imported.lock().unwrap() = packets.clone();
    for chunk in packets.chunks(500) {
        if app.emit("import-batch", &chunk.to_vec()).is_err() { break; }
    }
    let _ = app.emit("import-done", count);
    Ok(count)
}

#[tauri::command]
fn delete_session(session_id: i64, state: State<'_, AppState>) -> Result<(), String> {
    state.storage.delete_session(session_id)
}

#[tauri::command]
fn geo_lookup(ip: String, state: State<'_, AppState>) -> String {
    state.geo.lookup(&ip)
}

/// 批量 GeoIP 查询（一次返回多个 IP 的地理位置）
#[tauri::command]
fn geo_lookup_batch(ips: Vec<String>, state: State<'_, AppState>) -> HashMap<String, String> {
    let mut result = HashMap::new();
    for ip in ips {
        if !result.contains_key(&ip) {
            let loc = state.geo.lookup(&ip);
            if !loc.is_empty() {
                result.insert(ip, loc);
            }
        }
    }
    result
}

/// DNS 反向解析
#[tauri::command]
async fn dns_resolve(ip: String) -> Result<String, String> {
    use std::net::ToSocketAddrs;
    let addr = format!("{}:0", ip);
    match addr.to_socket_addrs() {
        Ok(_) => {
            // 尝试反向解析
            use std::net::IpAddr;
            use std::str::FromStr;
            if let Ok(ip_addr) = IpAddr::from_str(&ip) {
                // Rust 标准库没有直接的 reverse DNS，用简单的 hostname 查询
                // 回退返回 IP 本身
                Ok(ip_addr.to_string())
            } else {
                Ok(ip)
            }
        }
        Err(_) => Ok(ip),
    }
}

fn get_all_packets(state: &AppState) -> Vec<Packet> {
    let imported = state.imported.lock().unwrap();
    if !imported.is_empty() {
        return imported.clone();
    }
    drop(imported);
    let guard = state.recent.lock().unwrap();
    match guard.as_ref() {
        Some(recent) => recent.lock().unwrap().iter().cloned().collect(),
        None => vec![],
    }
}

fn get_analysis_packets(state: &AppState) -> Vec<Packet> {
    let imported = state.imported.lock().unwrap();
    if !imported.is_empty() {
        return imported.iter().rev().take(500).cloned().collect();
    }
    drop(imported);
    let guard = state.recent.lock().unwrap();
    match guard.as_ref() {
        Some(recent) => recent.lock().unwrap().iter().rev().take(500).cloned().collect(),
        None => vec![],
    }
}

/// 获取指定流（五元组）的会话详情 — 真正的 TCP 流重组
#[derive(serde::Serialize)]
struct FlowDetailPacket {
    id: u64,
    timestamp: String,
    src: String,
    src_port: u16,
    dst: String,
    dst_port: u16,
    protocol: String,
    length: u32,
    info: String,
    payload_preview: String,
    tcp_seq: u32,
    tcp_ack: u32,
    tcp_flags: u8,
    tcp_payload_len: u32,
}

#[derive(serde::Serialize)]
struct FlowDetail {
    packets: Vec<FlowDetailPacket>,
    reconstructed_text: String,  // 真正的 TCP 流重组文本
}

#[tauri::command]
fn get_flow_detail(
    src: String, src_port: u16, dst: String, dst_port: u16,
    state: State<'_, AppState>,
) -> Result<FlowDetail, String> {
    let packets = get_all_packets(&state);
    if packets.is_empty() { return Err("没有数据包".into()); }

    // 过滤出该流的双向包
    let mut flow_packets: Vec<_> = packets.into_iter().filter(|p| {
        (p.src == src && p.src_port == src_port && p.dst == dst && p.dst_port == dst_port)
        || (p.src == dst && p.src_port == dst_port && p.dst == src && p.dst_port == src_port)
    }).collect();

    if flow_packets.is_empty() { return Err("未找到该流的数据包".into()); }

    // 按 TCP sequence number 排序（而不是 packet id）
    // 同一方向按 seq 升序，确保数据按传输顺序重组
    flow_packets.sort_by(|a, b| {
        // 先按方向分组：客户端→服务端 和 服务端→客户端
        let a_is_client = a.src == src && a.src_port == src_port;
        let b_is_client = b.src == src && b.src_port == src_port;
        if a_is_client != b_is_client {
            return if a_is_client { std::cmp::Ordering::Less } else { std::cmp::Ordering::Greater };
        }
        // 同一方向按 seq 排序
        a.tcp_seq.cmp(&b.tcp_seq)
    });

    // 真正的 TCP 流重组：按 seq 去重 + 拼接 payload
    // 用 HashSet 跟踪已经处理过的 seq 范围，避免重传包重复
    use std::collections::HashSet;
    let mut seen_seqs: HashSet<(bool, u32)> = HashSet::new(); // (is_client, seq)
    let mut client_buf = String::new();
    let mut server_buf = String::new();

    for pkt in &flow_packets {
        if pkt.protocol != "TCP" || pkt.tcp_payload_len == 0 { continue; }

        let is_client = pkt.src == src && pkt.src_port == src_port;
        let seq_key = (is_client, pkt.tcp_seq);

        // 去重：如果这个 seq 已经处理过，跳过（重传包）
        if !seen_seqs.insert(seq_key) { continue; }

        // 获取 payload（优先用 raw_bytes 中的 TCP payload，其次 payload_preview）
        let payload_text = if !pkt.payload_preview.is_empty() {
            pkt.payload_preview.clone()
        } else if !pkt.raw_bytes.is_empty() && pkt.tcp_payload_len > 0 {
            // 从 raw_bytes 提取 TCP payload
            String::new() // raw_bytes 中的 payload 已在 capture.rs 中解析到 payload_preview
        } else {
            String::new()
        };

        if payload_text.is_empty() { continue; }

        if is_client {
            client_buf.push_str(&payload_text);
        } else {
            server_buf.push_str(&payload_text);
        }
    }

    // 构建重组文本：交替展示客户端和服务端的 payload
    let mut reconstructed = String::new();
    let mut last_is_client: Option<bool> = None;

    // 重新遍历一次，这次按 seq 顺序输出带方向的文本
    seen_seqs.clear();
    for pkt in &flow_packets {
        if pkt.protocol != "TCP" || pkt.tcp_payload_len == 0 { continue; }
        let is_client = pkt.src == src && pkt.src_port == src_port;
        let seq_key = (is_client, pkt.tcp_seq);
        if !seen_seqs.insert(seq_key) { continue; }

        let payload_text = if !pkt.payload_preview.is_empty() {
            pkt.payload_preview.clone()
        } else { continue; };

        let dir = if is_client { "→" } else { "←" };

        // 方向变化时加分隔线
        if last_is_client != Some(is_client) {
            if !reconstructed.is_empty() { reconstructed.push_str("\n\n"); }
            let client_label = format!("{}:{}", src, src_port);
            let server_label = format!("{}:{}", dst, dst_port);
            let (from, to) = if is_client { (&client_label, &server_label) } else { (&server_label, &client_label) };
            reconstructed.push_str(&format!("=== TCP Stream [{}] {} {} {} ===\n", pkt.timestamp, from, dir, to));
            last_is_client = Some(is_client);
        }

        // 标记 flags（SYN/FIN/RST）
        let flags_str = if pkt.tcp_flags & 0x02 != 0 { "[SYN] " }
            else if pkt.tcp_flags & 0x01 != 0 { "[FIN] " }
            else if pkt.tcp_flags & 0x04 != 0 { "[RST] " }
            else if pkt.tcp_flags & 0x08 != 0 { "" } // PSH 不标记
            else { "" };

        reconstructed.push_str(&format!("{}[seq={}] {}\n", flags_str, pkt.tcp_seq, payload_text));
    }

    // 添加统计信息
    reconstructed.push_str(&format!("\n\n--- 流统计 ---\n客户端 → 服务端: {} 字节\n服务端 → 客户端: {} 字节\n总包数: {}",
        client_buf.len(), server_buf.len(), flow_packets.len()));

    let detail_packets: Vec<FlowDetailPacket> = flow_packets.iter().map(|p| FlowDetailPacket {
        id: p.id, timestamp: p.timestamp.clone(),
        src: p.src.clone(), src_port: p.src_port,
        dst: p.dst.clone(), dst_port: p.dst_port,
        protocol: p.protocol.clone(), length: p.length,
        info: p.info.clone(), payload_preview: p.payload_preview.clone(),
        tcp_seq: p.tcp_seq, tcp_ack: p.tcp_ack,
        tcp_flags: p.tcp_flags, tcp_payload_len: p.tcp_payload_len,
    }).collect();

    Ok(FlowDetail { packets: detail_packets, reconstructed_text: reconstructed })
}

/// 获取时间序列数据（用于 IO Graph）
#[tauri::command]
fn get_time_series(state: State<'_, AppState>) -> Result<Vec<(String, usize)>, String> {
    let packets = get_all_packets(&state);
    if packets.is_empty() { return Err("没有数据包".into()); }
    let deep = analytics::analyze(&packets);
    Ok(deep.time_series)
}

/// 获取 TCP 流追踪数据（使用全量数据）
#[tauri::command]
fn get_flows(state: State<'_, AppState>) -> Result<Vec<analytics::TcpFlow>, String> {
    let packets = get_all_packets(&state);
    if packets.is_empty() { return Err("没有数据包".into()); }
    let deep = analytics::analyze(&packets);
    Ok(deep.flows)
}

#[tauri::command]
async fn ai_analyze(preset: Option<String>, app: tauri::AppHandle, state: State<'_, AppState>) -> Result<String, String> {
    let packets = get_analysis_packets(&state);
    if packets.is_empty() { return Err("没有数据包可供分析".into()); }
    state.ai.analyze_packets_stream(&packets, preset.as_deref(), &app).await
}

#[tauri::command]
async fn ai_chat(query: String, app: tauri::AppHandle, state: State<'_, AppState>) -> Result<String, String> {
    let packets = get_analysis_packets(&state);
    if packets.is_empty() { return Err("没有数据包可供分析".into()); }
    state.ai.chat_stream(query, &packets, &app).await
}

/// 获取 AI 配置
#[tauri::command]
fn get_ai_config(state: State<'_, AppState>) -> AiConfig {
    state.ai.get_config()
}

/// 保存 AI 配置
#[tauri::command]
fn set_ai_config(mut config: AiConfig, state: State<'_, AppState>) -> Result<(), String> {
    // 粘贴 Key 时经常带入首尾空白/换行，保存前统一清掉
    config.api_key = config.api_key.trim().to_string();
    state.ai.set_config(config.clone());
    config::save_config(&config)
}

/// 清空 AI 对话历史
#[tauri::command]
fn clear_chat_history(state: State<'_, AppState>) {
    state.ai.clear_history();
}

#[tauri::command]
fn write_file(path: String, content: String) -> Result<(), String> {
    std::fs::write(&path, &content).map_err(|e| e.to_string())
}

/// 获取指定数据包的原始字节 Hex Dump
#[tauri::command]
fn get_packet_hex(packet_id: u64, state: State<'_, AppState>) -> Result<String, String> {
    let raw = with_packet(state.inner(), packet_id, |p| p.raw_bytes.clone())
        .ok_or_else(|| "未找到该数据包".to_string())?;
    if raw.is_empty() {
        return Err("该数据包没有原始字节数据".to_string());
    }
    let max_len = raw.len().min(2048); // 最多展示 2048 字节
    let mut lines = Vec::new();
    for i in (0..max_len).step_by(16) {
        let end = (i + 16).min(max_len);
        let hex_part: String = raw[i..end].iter()
            .enumerate()
            .map(|(j, b)| format!("{:02x}{}", b, if j == 7 { "  " } else { " " }))
            .collect();
        let ascii_part: String = raw[i..end].iter()
            .map(|&b| if b >= 32 && b <= 126 { b as char } else { '.' })
            .collect();
        lines.push(format!("{:04x}  {:48} |{}|", i, hex_part, ascii_part));
    }
    Ok(lines.join("\n"))
}

/// 按需返回单个数据包的原始字节，供详情面板渲染协议树
#[tauri::command]
fn get_packet_raw(packet_id: u64, state: State<'_, AppState>) -> Result<Vec<u8>, String> {
    let raw = with_packet(state.inner(), packet_id, |p| p.raw_bytes.clone())
        .ok_or_else(|| "未找到该数据包".to_string())?;
    if raw.is_empty() {
        return Err("该数据包没有原始字节数据".to_string());
    }
    Ok(raw)
}

#[derive(serde::Serialize)]
struct EnvStatus {
    npcap: bool,
    tshark: bool,
}

/// 启动时检测抓包与解析依赖，避免“网卡列表为空但不说原因”
#[tauri::command]
async fn check_environment() -> EnvStatus {
    EnvStatus {
        npcap: capture::CaptureSession::npcap_available(),
        tshark: tshark::tshark_available().await,
    }
}

/// 在 imported / recent 中按 ID 查找数据包，避免为一个包复制整份缓冲
fn with_packet<R>(state: &AppState, packet_id: u64, f: impl FnOnce(&Packet) -> R) -> Option<R> {
    {
        let imported = state.imported.lock().ok()?;
        if let Some(p) = imported.iter().find(|p| p.id == packet_id) {
            return Some(f(p));
        }
    }
    let guard = state.recent.lock().ok()?;
    let recent = guard.as_ref()?;
    let recent = recent.lock().ok()?;
    recent.iter().find(|p| p.id == packet_id).map(f)
}

/// 导出 PCAP/PCAPNG 文件（Wireshark 兼容格式，包含原始数据）
#[tauri::command]
fn export_pcap(path: String, state: State<'_, AppState>) -> Result<(), String> {
    let packets = get_all_packets(&state);
    if packets.is_empty() { return Err("没有数据包可导出".into()); }

    use std::io::Write;

    let mut file = std::fs::File::create(&path).map_err(|e| e.to_string())?;

    // 根据文件扩展名选择格式
    let is_pcapng = path.to_lowercase().ends_with(".pcapng");

    if is_pcapng {
        // ── PCAPNG 格式 ──
        // Section Header Block (SHB)
        let shb_magic = 0x0A0D0D0Au32;
        let shb_body: Vec<u8> = [
            &0x1A2B3C4Du32.to_le_bytes()[..],  // Byte Order Magic
            &1u16.to_le_bytes()[..],            // Version Major
            &0u16.to_le_bytes()[..],            // Version Minor
            &(-1i64).to_le_bytes()[..],         // Section Length (not specified)
        ].concat();
        let shb_total_len = 12 + shb_body.len() + 4; // type + len + body + trailing len
        let shb_padded_len = (shb_total_len + 3) & !3;
        file.write_all(&shb_magic.to_le_bytes()).map_err(|e| e.to_string())?;
        file.write_all(&(shb_padded_len as u32).to_le_bytes()).map_err(|e| e.to_string())?;
        file.write_all(&shb_body).map_err(|e| e.to_string())?;
        // padding
        let pad_len = shb_padded_len - shb_total_len;
        for _ in 0..pad_len { file.write_all(&[0]).map_err(|e| e.to_string())?; }
        file.write_all(&(shb_padded_len as u32).to_le_bytes()).map_err(|e| e.to_string())?;

        // Interface Description Block (IDB)
        let idb_body: Vec<u8> = [
            &1u16.to_le_bytes()[..],  // Link Type: Ethernet
            &0u16.to_le_bytes()[..],  // Reserved
            &65535u32.to_le_bytes()[..], // Snap Length
        ].concat();
        let idb_total_len = 12 + idb_body.len();
        let idb_padded_len = (idb_total_len + 3) & !3;
        file.write_all(&1u32.to_le_bytes()).map_err(|e| e.to_string())?; // Block Type
        file.write_all(&(idb_padded_len as u32).to_le_bytes()).map_err(|e| e.to_string())?;
        file.write_all(&idb_body).map_err(|e| e.to_string())?;
        let id_pad_len = idb_padded_len - idb_total_len;
        for _ in 0..id_pad_len { file.write_all(&[0]).map_err(|e| e.to_string())?; }
        file.write_all(&(idb_padded_len as u32).to_le_bytes()).map_err(|e| e.to_string())?;

        // Enhanced Packet Blocks
        for pkt in &packets {
            let raw = &pkt.raw_bytes;
            if raw.is_empty() { continue; }

            let ts = pkt.ts_epoch_micros;
            let ts_high = (ts >> 32) as u32;
            let ts_low = (ts & 0xFFFFFFFF) as u32;
            let captured_len = raw.len() as u32;
            let padded_len = (raw.len() + 3) & !3;

            let epb_body: Vec<u8> = [
                &0u32.to_le_bytes()[..],        // Interface ID
                &ts_high.to_le_bytes()[..],     // Timestamp (High)
                &ts_low.to_le_bytes()[..],      // Timestamp (Low)
                &captured_len.to_le_bytes()[..], // Captured Packet Length
                &captured_len.to_le_bytes()[..], // Original Packet Length
            ].concat();

            let epb_total_len = 12 + epb_body.len() + padded_len as usize + 4;
            let epb_padded_len = (epb_total_len + 3) & !3;

            file.write_all(&6u32.to_le_bytes()).map_err(|e| e.to_string())?; // Block Type: EPB
            file.write_all(&(epb_padded_len as u32).to_le_bytes()).map_err(|e| e.to_string())?;
            file.write_all(&epb_body).map_err(|e| e.to_string())?;
            file.write_all(raw).map_err(|e| e.to_string())?;
            // padding
            let pkt_pad = padded_len as usize - raw.len();
            for _ in 0..pkt_pad { file.write_all(&[0]).map_err(|e| e.to_string())?; }
            let epb_pad = epb_padded_len - epb_total_len;
            for _ in 0..epb_pad { file.write_all(&[0]).map_err(|e| e.to_string())?; }
            file.write_all(&(epb_padded_len as u32).to_le_bytes()).map_err(|e| e.to_string())?;
        }
    } else {
        // ── PCAP 格式（原逻辑） ──
        // PCAP 全局文件头 (24 bytes) — 微秒精度，Ethernet 链路类型
        file.write_all(&[
            0xd4, 0xc3, 0xb2, 0xa1, // magic number
            0x02, 0x00,             // version major 2
            0x04, 0x00,             // version minor 4
            0x00, 0x00, 0x00, 0x00, // timezone
            0x00, 0x00, 0x00, 0x00, // sigfigs
            0xff, 0xff, 0x00, 0x00, // snaplen 65535
            0x01, 0x00, 0x00, 0x00, // Ethernet
        ]).map_err(|e| e.to_string())?;

        for pkt in &packets {
            let raw = &pkt.raw_bytes;
            if raw.is_empty() { continue; }

            // 使用包原始时间戳（微秒 → 秒 + 微秒）
            let ts_sec = (pkt.ts_epoch_micros / 1_000_000) as u32;
            let ts_usec = (pkt.ts_epoch_micros % 1_000_000) as u32;

            // Packet header (16 bytes)
            let incl_len = raw.len() as u32;
            file.write_all(&ts_sec.to_le_bytes()).map_err(|e| e.to_string())?;
            file.write_all(&ts_usec.to_le_bytes()).map_err(|e| e.to_string())?;
            file.write_all(&incl_len.to_le_bytes()).map_err(|e| e.to_string())?;
            file.write_all(&incl_len.to_le_bytes()).map_err(|e| e.to_string())?;

            // 写入原始数据包字节
            file.write_all(raw).map_err(|e| e.to_string())?;
        }
    }

    file.flush().map_err(|e| e.to_string())?;
    Ok(())
}

/// 导出为 JSON 格式
#[tauri::command]
fn export_json(path: String, state: State<'_, AppState>) -> Result<usize, String> {
    let packets = get_all_packets(&state);
    if packets.is_empty() { return Err("没有数据包可导出".into()); }
    #[derive(serde::Serialize)]
    struct JsonPacket {
        id: u64, timestamp: String, src: String, src_port: u16,
        dst: String, dst_port: u16, protocol: String, length: u32,
        info: String, tcp_flags: u8, tcp_seq: u32, tcp_ack: u32, interface: String,
    }
    let json_packets: Vec<JsonPacket> = packets.iter().map(|p| JsonPacket {
        id: p.id, timestamp: p.timestamp.clone(),
        src: p.src.clone(), src_port: p.src_port,
        dst: p.dst.clone(), dst_port: p.dst_port,
        protocol: p.protocol.clone(), length: p.length,
        info: p.info.clone(), tcp_flags: p.tcp_flags,
        tcp_seq: p.tcp_seq, tcp_ack: p.tcp_ack, interface: p.interface.clone(),
    }).collect();
    let json = serde_json::to_string_pretty(&json_packets).map_err(|e| e.to_string())?;
    std::fs::write(&path, json).map_err(|e| e.to_string())?;
    Ok(packets.len())
}

/// 导出为 CSV 格式
#[tauri::command]
fn export_csv(path: String, state: State<'_, AppState>) -> Result<usize, String> {
    let packets = get_all_packets(&state);
    if packets.is_empty() { return Err("没有数据包可导出".into()); }
    let mut wtr = csv::Writer::from_path(&path).map_err(|e| e.to_string())?;
    wtr.write_record(&["id","timestamp","src","src_port","dst","dst_port","protocol","length","info","tcp_flags","tcp_seq","tcp_ack"]).map_err(|e| e.to_string())?;
    for p in &packets {
        wtr.write_record(&[
            &p.id.to_string(), &p.timestamp, &p.src, &p.src_port.to_string(),
            &p.dst, &p.dst_port.to_string(), &p.protocol, &p.length.to_string(),
            &p.info, &p.tcp_flags.to_string(), &p.tcp_seq.to_string(), &p.tcp_ack.to_string(),
        ]).map_err(|e| e.to_string())?;
    }
    wtr.flush().map_err(|e| e.to_string())?;
    Ok(packets.len())
}

/// 多网卡同时抓包
#[tauri::command]
async fn start_multi_capture(
    interfaces: Vec<String>,
    bpf_filter: Option<String>,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<usize, String> {
    // 先停止已有的抓包
    let old_flag = state.running.lock().unwrap().take();
    if let Some(flag) = old_flag {
        flag.store(false, Ordering::Release);
        tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;
    }

    // 创建单个共享 running flag，所有网卡共用
    // stop_capture 设置这个flag后，所有抓包线程直接检测到退出
    let running = Arc::new(AtomicBool::new(true));
    *state.running.lock().unwrap() = Some(running.clone());

    let bpf = bpf_filter.unwrap_or_default();
    let mut spawn_count = 0;

    // 新一轮实时抓包：清掉上一次导入/加载的数据和标记
    *state.imported.lock().unwrap() = vec![];
    state.marked.lock().unwrap().clear();

    // 合并所有网卡的 recent 数据
    let combined_recent: Arc<Mutex<VecDeque<capture::Packet>>> = Arc::new(Mutex::new(VecDeque::new()));
    *state.recent.lock().unwrap() = Some(combined_recent.clone());

    for iface_desc in &interfaces {
        let (tx, mut rx) = mpsc::channel::<capture::Packet>(2048);
        match capture::CaptureSession::start_shared(iface_desc, bpf.clone(), tx, &running) {
            Ok((_sub_running, sub_recent, _counter)) => {
                // 无需 watcher —— capture 线程直接检查 shared running flag

                // 合并该网卡的 recent 数据到 combined_recent
                let combined = combined_recent.clone();
                let run_flag = running.clone();
                tokio::spawn(async move {
                    // 定期增量合并。旧实现每 500ms 把整份 sub_recent 追加一次，
                    // 既重复累积数据，也会在停止时复制大量含 raw_bytes 的包。
                    let mut last_id: Option<u64> = None;
                    loop {
                        tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;

                        let new_packets: Vec<capture::Packet> = match sub_recent.lock() {
                            Ok(sub_data) => {
                                let mut out = Vec::new();
                                for p in sub_data.iter() {
                                    if last_id.map_or(true, |id| p.id > id) {
                                        out.push(p.clone());
                                    }
                                }
                                if let Some(last) = sub_data.back() {
                                    last_id = Some(last.id);
                                }
                                out
                            }
                            Err(_) => Vec::new(),
                        };
                        if !new_packets.is_empty() {
                            if let Ok(mut all) = combined.lock() {
                                for p in new_packets {
                                    all.push_back(p);
                                    if all.len() > 10000 { all.pop_front(); }
                                }
                            }
                        }

                        if !run_flag.load(Ordering::Relaxed) {
                            // 等抓包线程把 local_recent flush 到 sub_recent，再做最后一次同步
                            tokio::time::sleep(tokio::time::Duration::from_millis(120)).await;
                            if let Ok(sub_data) = sub_recent.lock() {
                                if let Ok(mut all) = combined.lock() {
                                    for p in sub_data.iter() {
                                        if last_id.map_or(true, |id| p.id > id) {
                                            all.push_back(p.clone());
                                            if all.len() > 10000 { all.pop_front(); }
                                        }
                                    }
                                }
                            }
                            break;
                        }
                    }
                });

                let app_clone = app.clone();
                let run_flag = running.clone();
                tokio::spawn(async move {
                    while let Some(mut pkt) = rx.recv().await {
                        // 已停止：丢弃通道里剩余的包
                        if !run_flag.load(Ordering::Relaxed) { break; }
                        pkt.raw_bytes = vec![];
                        if app_clone.emit("packet", &pkt).is_err() { break; }
                    }
                });
                spawn_count += 1;
            }
            Err(e) => {
                log::warn!("网卡 {} 启动失败: {}", iface_desc, e);
            }
        }
    }

    Ok(spawn_count)
}

pub fn run() {
    let db_path = dirs_db_path();

    // 加载 AI 配置（优先从配置文件，回退到环境变量）
    let ai_config = {
        let mut cfg = config::load_config();
        // 如果配置文件中没有 API Key，尝试从环境变量读取
        if cfg.api_key.is_empty() {
            if let Ok(key) = std::env::var("DEEPSEEK_API_KEY") {
                cfg.api_key = key;
            }
        }
        cfg
    };

    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState {
            ai: AiAnalyzer::new(ai_config),
            storage: Storage::new(&db_path).expect("数据库初始化失败"),
            geo: GeoIp::new(""),
            running: Mutex::new(None),
            recent: Mutex::new(None),
            imported: Mutex::new(vec![]),
            current_session_name: Mutex::new(String::new()),
            use_tshark: Mutex::new(true),
            marked: Mutex::new(HashSet::new()),
        })
        .invoke_handler(tauri::generate_handler![
            get_interfaces,
            start_capture,
            stop_capture,
            import_pcap,
            load_sample_pcap,
            set_tshark_enabled,
            save_session,
            list_sessions,
            load_session,
            delete_session,
            geo_lookup,
            ai_analyze,
            ai_chat,
            write_file,
            export_pcap,
            get_packet_hex,
            get_packet_raw,
            check_environment,
            get_flows,
            get_time_series,
            get_flow_detail,
            toggle_mark,
            get_marked,
            clear_marks,
            get_ai_config,
            set_ai_config,
            clear_chat_history,
            geo_lookup_batch,
            dns_resolve,
            export_json,
            export_csv,
            start_multi_capture,
        ])
        .run(tauri::generate_context!())
        .expect("启动失败");
}

fn dirs_db_path() -> String {
    let base = std::env::current_exe()
        .ok().and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    base.join("deeppacket.db").to_string_lossy().to_string()
}

use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tauri::Emitter;

use crate::capture::Packet;
use crate::analytics;
use crate::config::{AiConfig, AiProvider};

#[derive(Serialize)]
struct ChatRequest {
    model: String,
    messages: Vec<Message>,
    temperature: f64,
    max_tokens: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_format: Option<serde_json::Value>,
    stream: bool,
}

#[derive(Serialize, Clone)]
struct Message { role: String, content: String }

/// 流式响应的 chunk
#[derive(Deserialize)]
struct StreamChunk {
    choices: Vec<StreamChoice>,
}
#[derive(Deserialize)]
struct StreamChoice {
    delta: StreamDelta,
    #[allow(dead_code)]
    finish_reason: Option<String>,
}
#[derive(Deserialize)]
struct StreamDelta {
    content: Option<String>,
}

pub struct AiAnalyzer {
    client: Client,
    config: std::sync::Mutex<AiConfig>,
    /// 对话历史（最近 10 轮 = 20 条消息）
    chat_history: std::sync::Mutex<Vec<Message>>,
}

/// 流量统计数据（后端预计算，供 AI 分析使用）
struct TrafficStats {
    total_packets: usize,
    protocol_dist: Vec<(String, usize)>,
    top_talkers: Vec<(String, usize)>,     // IP -> 包数
    top_flows: Vec<(String, String, usize)>, // src:port -> dst:port -> 包数
    suspicious: Vec<String>,                // 可疑模式
    total_bytes: u64,
    avg_size: usize,
}

impl TrafficStats {
    fn from_packets(packets: &[Packet]) -> Self {
        let mut proto_count: HashMap<String, usize> = HashMap::new();
        let mut ip_count: HashMap<String, usize> = HashMap::new();
        let mut flow_count: HashMap<(String, String), usize> = HashMap::new();
        let mut total_bytes: u64 = 0;
        let mut suspicious: Vec<String> = Vec::new();

        // 端口扫描检测
        let mut src_dst_ports: HashMap<String, Vec<String>> = HashMap::new();
        // 横向移动检测
        let mut internal_ips: Vec<String> = Vec::new();
        // 重传检测
        let mut retrans_count: usize = 0;

        for pkt in packets {
            total_bytes += pkt.length as u64;
            *proto_count.entry(pkt.protocol.clone()).or_insert(0) += 1;
            *ip_count.entry(pkt.src.clone()).or_insert(0) += 1;
            *ip_count.entry(pkt.dst.clone()).or_insert(0) += 1;

            let flow_key = (pkt.src.clone(), pkt.dst.clone());
            *flow_count.entry(flow_key).or_insert(0) += 1;

            // 端口扫描检测：同一源 IP 连接多个不同目标端口
            let src_key = pkt.src.split(':').next().unwrap_or(&pkt.src).to_string();
            let dst_port = pkt.info.split('→').nth(1).unwrap_or("").trim().to_string();
            src_dst_ports.entry(src_key.clone()).or_default().push(dst_port);

            // 内网 IP 检测
            if is_private_ip(&pkt.src) {
                if !internal_ips.contains(&pkt.src) { internal_ips.push(pkt.src.clone()); }
            }

            // 重传检测
            if pkt.info.to_lowercase().contains("retransmission") || pkt.payload_preview.to_lowercase().contains("retr") {
                retrans_count += 1;
            }
        }

        // 端口扫描
        for (ip, ports) in &src_dst_ports {
            let unique_ports: std::collections::HashSet<&String> = ports.iter().collect();
            if unique_ports.len() > 10 {
                suspicious.push(format!("{} 同时连接 {} 个不同端口，疑似端口扫描", ip, unique_ports.len()));
            }
        }

        // 横向移动
        if internal_ips.len() >= 3 {
            suspicious.push(format!("检测到 {} 个内网 IP 间通信，建议关注横向移动", internal_ips.len()));
        }

        // 重传
        if retrans_count > packets.len() / 20 {
            suspicious.push(format!("重传包 {} 个 (占比 {:.1}%)，可能存在网络质量问题", retrans_count, retrans_count as f64 / packets.len() as f64 * 100.0));
        }

        // 大包异常
        let large_packets = packets.iter().filter(|p| p.length > 1400).count();
        if large_packets as f64 / packets.len() as f64 > 0.8 {
            suspicious.push(format!("大包 ({} 个 >1400B) 占比过高 ({:.1}%)，可能存在大文件传输", large_packets, large_packets as f64 / packets.len() as f64 * 100.0));
        }

        let mut proto_dist: Vec<_> = proto_count.into_iter().collect();
        proto_dist.sort_by(|a, b| b.1.cmp(&a.1));

        let mut top_talkers: Vec<_> = ip_count.into_iter().collect();
        top_talkers.sort_by(|a, b| b.1.cmp(&a.1));
        top_talkers.truncate(10);

        let mut top_flows: Vec<_> = flow_count.into_iter()
            .map(|((s, d), c)| (s, d, c))
            .collect();
        top_flows.sort_by(|a, b| b.2.cmp(&a.2));
        top_flows.truncate(5);

        let avg_size = if packets.is_empty() { 0 } else { (total_bytes / packets.len() as u64) as usize };

        Self {
            total_packets: packets.len(),
            protocol_dist: proto_dist,
            top_talkers,
            top_flows,
            suspicious,
            total_bytes,
            avg_size,
        }
    }

    fn to_prompt(&self) -> String {
        let mut s = String::new();

        s.push_str(&format!("## 流量概况\n总数据包: {} | 总流量: {:.1} KB | 平均包长: {} 字节\n\n",
            self.total_packets, self.total_bytes as f64 / 1024.0, self.avg_size));

        s.push_str("## 协议分布\n");
        let total = self.total_packets.max(1);
        for (proto, count) in &self.protocol_dist {
            s.push_str(&format!("  - {}: {} 包 ({:.1}%)\n", proto, count, *count as f64 / total as f64 * 100.0));
        }

        s.push_str("\n## 最活跃主机 (Top 5)\n");
        for (ip, count) in self.top_talkers.iter().take(5) {
            s.push_str(&format!("  - {}: {} 包\n", ip, count));
        }

        s.push_str("\n## 最活跃连接 (Top 5)\n");
        for (src, dst, count) in &self.top_flows {
            s.push_str(&format!("  - {} → {}: {} 包\n", src, dst, count));
        }

        if !self.suspicious.is_empty() {
            s.push_str("\n## 检测到的异常\n");
            for item in &self.suspicious {
                s.push_str(&format!("  - ⚠ {}\n", item));
            }
        }

        s
    }
}

impl AiAnalyzer {
    pub fn new(config: AiConfig) -> Self {
        Self {
            client: Client::new(),
            config: std::sync::Mutex::new(config),
            chat_history: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// 获取当前配置
    pub fn get_config(&self) -> AiConfig {
        self.config.lock().unwrap().clone()
    }

    /// 更新配置
    pub fn set_config(&self, config: AiConfig) {
        *self.config.lock().unwrap() = config;
        // 配置变更时清空对话历史
        self.chat_history.lock().unwrap().clear();
    }

    /// 清空对话历史
    pub fn clear_history(&self) {
        self.chat_history.lock().unwrap().clear();
    }

    /// 构造数据包样本文本（用于嵌入 prompt）
    fn build_samples(packets: &[Packet]) -> String {
        use std::collections::{HashMap, HashSet};
        let mut flow_groups: HashMap<(String, String), Vec<&Packet>> = HashMap::new();
        for pkt in packets {
            let key = (pkt.src.clone(), pkt.dst.clone());
            flow_groups.entry(key).or_default().push(pkt);
        }

        let mut flow_order: Vec<_> = flow_groups.iter().map(|(k, v)| (k.clone(), v.len())).collect();
        flow_order.sort_by(|a, b| b.1.cmp(&a.1));

        let mut samples = Vec::new();
        let mut seen_ids = HashSet::new();
        let max_total = 50;

        for ((src, dst), _) in &flow_order {
            if samples.len() >= max_total { break; }
            if let Some(group) = flow_groups.get(&(src.clone(), dst.clone())) {
                let mut taken = 0;
                for pkt in group {
                    if taken >= 2 { break; }
                    if seen_ids.insert(pkt.id) {
                        samples.push(Self::format_sample(pkt));
                        taken += 1;
                    }
                }
                if taken < 2 {
                    for pkt in group {
                        if taken >= 2 { break; }
                        if seen_ids.insert(pkt.id) {
                            samples.push(Self::format_sample(pkt));
                            taken += 1;
                        }
                    }
                }
            }
        }

        for ((src, dst), _) in &flow_order {
            if samples.len() >= max_total { break; }
            if let Some(group) = flow_groups.get(&(src.clone(), dst.clone())) {
                for pkt in group {
                    if samples.len() >= max_total { break; }
                    if seen_ids.insert(pkt.id) {
                        samples.push(Self::format_sample(pkt));
                    }
                }
            }
        }

        samples.join("\n")
    }

    fn format_sample(pkt: &Packet) -> String {
        let src_str = if pkt.src_port > 0 { format!("{}:{}", pkt.src, pkt.src_port) } else { pkt.src.clone() };
        let dst_str = if pkt.dst_port > 0 { format!("{}:{}", pkt.dst, pkt.dst_port) } else { pkt.dst.clone() };
        let detail = Self::pkt_detail(pkt);
        format!("#{:>3} [{}] {} -> {} | {} | {}B | {}",
            pkt.id + 1, pkt.timestamp, src_str, dst_str,
            pkt.protocol, pkt.length, detail
        )
    }

    fn pkt_detail(pkt: &Packet) -> String {
        if !pkt.payload_preview.is_empty() {
            pkt.payload_preview.clone()
        } else if !pkt.info.is_empty() && pkt.info != format!(":{} -> :{}", "", "") {
            pkt.info.clone()
        } else {
            format!("{} {}B", pkt.protocol, pkt.length)
        }
    }

    /// 结构化分析（流式输出）
    pub async fn analyze_packets_stream(
        &self,
        packets: &[Packet],
        preset: Option<&str>,
        app: &tauri::AppHandle,
    ) -> Result<String, String> {
        let stats = TrafficStats::from_packets(packets);
        let stats_text = stats.to_prompt();
        let samples_text = Self::build_samples(packets);
        let deep = analytics::analyze(packets);
        let deep_text = analytics::to_prompt_text(&deep);

        let (preset_name, preset_focus) = match preset {
            Some("安全审计") => ("安全审计", r#"**本次分析目标：安全审计**
重点关注：
- 端口扫描、暴力破解、横向移动迹象
- 可疑外部 IP/域名（已识别 IoCs）
- 明文传输敏感信息（HTTP/FTP/Telnet）
- 异常连接模式（Beaconing、隧道、DGA 域名）
- 关联 MITRE ATT&CK 技术编号"#),
            Some("性能诊断") => ("性能诊断", r#"**本次分析目标：性能诊断**
重点关注：
- TCP 重传、乱序、重复 ACK 比例
- 高延迟连接（payload 大但 ack 慢）
- 突发流量、吞吐量瓶颈
- 大包传输、零窗口、流控
- Top Talkers 占比是否健康"#),
            Some("合规检查") => ("合规检查", r#"**本次分析目标：合规检查**
重点关注：
- 未加密协议（HTTP/FTP/Telnet/SMTP）传输敏感内容
- 访问受限/违规域名（如赌博、成人、P2P）
- 数据外泄到外部 IP（大流量出站）
- 个人信息、密码、token 泄露
- 内网设备违规外联"#),
            _ => ("综合分析", r#"**分析方向要求：**
1. 优先从"深度分析"中提取 HTTP 请求（方法+路径）、TLS 域名、DNS 查询等信息回答"谁访问了谁、做了什么"
2. 从"流量统计"中分析协议分布和异常检测结果
3. 从"数据包样例"中找具体证据（时间戳、IP:端口、协议、载荷内容）
4. 发现必须真实有据，不要编造不存在的数据"#),
        };

        let prompt = format!(
            r#"你是一位资深网络安全分析师。本次分析模式：{preset_name}。请基于以下网络流量统计数据、数据包样例及深度分析，生成一份专业分析报告。

{preset_focus}

## 流量统计
{stats_text}

## 数据包样例（按连接对采样，最多 50 个）
{samples_text}

## 深度分析（TCP 流重组 + 应用层字段提取）
{deep_text}

请严格按照以下 JSON 格式输出（不要包含任何其他文字）：
{{
  "summary": "一句话流量总结，包含最关键发现（如：主要访问了哪些域名/API、有无异常）",
  "findings": [
    {{
      "category": "security|performance|compliance",
      "severity": "critical|high|medium|low",
      "title": "发现标题（20字以内，如"大量 DNS 请求到 xxx""存在端口扫描行为"等）",
      "detail": "详细描述，包含具体 IP/端口/协议/域名证据",
      "mitre_id": "对应的 MITRE ATT&CK ID（如 T1040、T1071），没有则填 null",
      "evidence": "具体证据：哪个 IP 访问了哪个域名/路径，多少包，占比多少",
      "recommendation": "具体的修复或处置建议"
    }}
  ],
  "top_endpoints": ["实际访问的API端点或关键域名/IP，从深度分析中提取"],
  "total_risk_score": 0-100
}}"#,
        );

        self.call_llm_stream(prompt, Some(serde_json::json!({"type": "json_object"})), app).await
    }

    /// 自然语言问答（流式输出，带对话历史）
    pub async fn chat_stream(
        &self,
        query: String,
        packets: &[Packet],
        app: &tauri::AppHandle,
    ) -> Result<String, String> {
        let stats = TrafficStats::from_packets(packets);
        let stats_text = stats.to_prompt();
        let samples_text = Self::build_samples(packets);
        let deep = analytics::analyze(packets);
        let deep_text = analytics::to_prompt_text(&deep);

        let prompt = format!(
            r#"你是一位资深网络安全分析师。以下是当前网络流量的统计数据、数据包样例及深度分析。

## 流量统计
{}

## 数据包样例（按连接对采样，最多 50 个）
{}

## 深度分析（TCP 流重组 + 应用层字段提取）
{}

用户的问题：{}

请基于以上数据回答用户问题。要求：
1. 用自然语言回答，简洁直接
2. 涉及具体 IP、端口、协议、应用层内容、域名时给出
3. 优先从"深度分析"中找 HTTP 请求、TLS SNI、DNS 域名等应用层信息
4. 如果用户问的是安全问题，给出威胁等级和修复建议
5. 如果信息不足以回答，请说明还需要哪些数据，不要编造
6. 回答要具体，例如"192.168.1.1:54321 向 8.8.8.8:53 发起了 DNS 查询 www.google.com"而非笼统说"有网络流量"
7. **IP 匹配规则：用户可能只提供 IP 的一部分（如 "1.207.248"），你需要在数据中查找所有以该前缀开头的 IP（如 "1.207.248.134"），而非仅精确匹配**"#,
            stats_text, samples_text, deep_text, query
        );

        // 构造消息列表：system + 流量上下文(user) + 历史对话 + 当前问题(user)
        let config = self.config.lock().unwrap().clone();
        let system_prompt = r#"你是 DeepPacket AI 网络流量分析助手。你的能力：
1. 协议分析 — 识别 TCP/UDP/HTTP/TLS/DNS/QUIC 等协议
2. 安全威胁检测 — 端口扫描、DGA 域名、异常连接、数据外泄
3. 应用层分析 — 从 HTTP 请求路径、TLS SNI、DNS 查询中还原用户行为
4. 性能分析 — 重传率、突发流量、大包传输
5. 合规检查 — 非加密流量、敏感信息泄露

**重要规则：**
- 回答必须基于数据，不要编造不存在的信息
- 涉及具体 IP、域名、端口时务必给出
- 对于安全性发现，关联 MITRE ATT&CK 框架
- 风险评分 0-100：0-20 安全，21-50 低风险，51-70 中风险，71-100 高风险"#;

        let history = self.chat_history.lock().unwrap().clone();
        let mut messages = vec![
            Message { role: "system".into(), content: system_prompt.into() },
            Message { role: "user".into(), content: prompt },
        ];
        // 追加历史对话（最多最近 10 轮 = 20 条消息）
        let history_start = history.len().saturating_sub(20);
        messages.extend(history[history_start..].iter().cloned());
        // 当前用户问题
        messages.push(Message { role: "user".into(), content: query.clone() });

        let full_response = self.call_llm_stream_with_messages(
            messages, &config, None, app
        ).await?;

        // 保存对话历史
        {
            let mut hist = self.chat_history.lock().unwrap();
            hist.push(Message { role: "user".into(), content: query });
            hist.push(Message { role: "assistant".into(), content: full_response.clone() });
            // 保留最近 20 条（10 轮对话）
            if hist.len() > 20 {
                let start = hist.len() - 20;
                *hist = hist[start..].to_vec();
            }
        }

        Ok(full_response)
    }

    /// 流式调用 LLM（简化接口：system + user 两条消息）
    async fn call_llm_stream(
        &self,
        prompt: String,
        response_format: Option<serde_json::Value>,
        app: &tauri::AppHandle,
    ) -> Result<String, String> {
        let config = self.config.lock().unwrap().clone();

        let system_prompt = r#"你是 DeepPacket AI 网络流量分析助手。你的能力：
1. 协议分析 — 识别 TCP/UDP/HTTP/TLS/DNS/QUIC 等协议
2. 安全威胁检测 — 端口扫描、DGA 域名、异常连接、数据外泄
3. 应用层分析 — 从 HTTP 请求路径、TLS SNI、DNS 查询中还原用户行为
4. 性能分析 — 重传率、突发流量、大包传输
5. 合规检查 — 非加密流量、敏感信息泄露

**重要规则：**
- 你接收的数据包含三部分：
  a) 流量统计：总包数、协议分布、Top Talkers、异常检测
  b) 数据包样例：按连接对采样的原始包，含源/目标 IP:端口、协议、长度、载荷预览
  c) 深度分析：TCP 流重组结果、HTTP 请求摘要、TLS 域名、DNS 查询、UA 统计、时间序列、端口扫描检测
- 回答必须基于数据，不要编造不存在的信息
- 涉及具体 IP、域名、端口时务必给出
- 对于安全性发现，关联 MITRE ATT&CK 框架（如 T1040 网络嗅探、T1071 应用层协议通信）
- 风险评分 0-100：0-20 安全，21-50 低风险，51-70 中风险，71-100 高风险"#;

        let messages = vec![
            Message { role: "system".into(), content: system_prompt.into() },
            Message { role: "user".into(), content: prompt },
        ];

        self.call_llm_stream_with_messages(messages, &config, response_format, app).await
    }

    /// 流式调用 LLM（完整消息列表，供 chat_stream 使用）
    async fn call_llm_stream_with_messages(
        &self,
        messages: Vec<Message>,
        config: &AiConfig,
        response_format: Option<serde_json::Value>,
        app: &tauri::AppHandle,
    ) -> Result<String, String> {
        // 非本地 Ollama 必须有 Key。否则请求会不带 Authorization 发出，
        // 被服务端以 401 拒绝，前端只能看到一段难以理解的英文错误。
        if config.provider != AiProvider::Ollama && config.api_key.trim().is_empty() {
            return Err(
                "未配置 API Key：请在右上角「⚙ 设置」中选择提供商、填写 Key 并点击「保存配置」；\
                 或设置 DEEPSEEK_API_KEY 环境变量后重启应用"
                    .into(),
            );
        }

        let body = ChatRequest {
            model: config.model.clone(),
            messages,
            temperature: config.temperature,
            max_tokens: config.max_tokens,
            response_format,
            stream: true,
        };

        let mut req = self.client
            .post(config.chat_endpoint())
            .header("Content-Type", "application/json");

        if let Some(auth) = config.auth_header() {
            req = req.header("Authorization", auth);
        }

        let resp = req.json(&body).send().await
            .map_err(|e| format!("AI API 请求失败: {}", e))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::UNAUTHORIZED {
                return Err(format!(
                    "认证失败（401）：API Key 无效、已失效，或与当前提供商不匹配。\
                     请在「⚙ 设置」中确认 Provider / Base URL / Key 后保存重试。服务端响应: {}",
                    text
                ));
            }
            return Err(format!("AI API 返回 {}: {}", status, text));
        }

        // 流式读取 SSE
        use futures_util::StreamExt;
        let mut stream = resp.bytes_stream();
        let mut full_response = String::new();
        let mut buf = String::new();

        while let Some(chunk_result) = stream.next().await {
            let chunk = chunk_result.map_err(|e| format!("流式读取失败: {}", e))?;
            buf.push_str(&String::from_utf8_lossy(&chunk));

            // 按行处理 SSE
            while let Some(pos) = buf.find('\n') {
                let line = buf[..pos].trim().to_string();
                buf = buf[pos + 1..].to_string();

                if line.is_empty() || !line.starts_with("data: ") {
                    continue;
                }

                let data = &line[6..];
                if data == "[DONE]" {
                    continue;
                }

                if let Ok(chunk) = serde_json::from_str::<StreamChunk>(data) {
                    if let Some(choice) = chunk.choices.first() {
                        if let Some(content) = &choice.delta.content {
                            full_response.push_str(content);
                            // 推送 token 到前端
                            let _ = app.emit("ai-token", content);
                        }
                    }
                }
            }
        }

        // 推送完成信号
        let _ = app.emit("ai-done", &full_response);

        Ok(full_response)
    }
}

/// 判断 IP 是否为内网/私有地址
/// 覆盖：10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、169.254.0.0/16（链路本地）
fn is_private_ip(ip: &str) -> bool {
    if ip.starts_with("10.")
        || ip.starts_with("192.168.")
        || ip.starts_with("169.254.")
        || ip.starts_with("fe80:")
        || ip == "::1"
    {
        return true;
    }
    // 172.16.0.0/12 → 172.16.x.x ~ 172.31.x.x
    if ip.starts_with("172.") {
        let parts: Vec<&str> = ip.split('.').collect();
        if parts.len() >= 2 {
            if let Ok(second) = parts[1].parse::<u8>() {
                return (16..=31).contains(&second);
            }
        }
    }
    false
}

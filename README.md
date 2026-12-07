# DeepPacket AI

> **把「抓包 → 解析 → 流追踪 → AI 分析」收进一个 Windows 窗口：实时抓包或导入 PCAP，DeepSeek 直接告诉你流量里发生了什么、有没有风险。**

![Tauri](https://img.shields.io/badge/Tauri-2.x-24C8DB?logo=tauri&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-1.80+-000000?logo=rust&logoColor=white)
![Vue](https://img.shields.io/badge/Vue-3.5-42B883?logo=vue.js&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D4?logo=windows&logoColor=white)
![Status](https://img.shields.io/badge/Status-v1.0.0-blue)

DeepPacket AI 是一个面向 Windows 的 AI 抓包分析工作台。后端用 Rust + Npcap 直接抓包，前端用 Vue 3 做 5 万级列表的虚拟滚动，AI 侧把结构化流量特征交给大模型，输出带证据、风险评分和 MITRE ATT&CK 编号的分析报告。

> 当前版本为 **v1.0.0**，作者 **zl**。这是一个个人项目，功能开发已停止，保留源码作为完整实现参考。实时抓包仍为采样推送，未实现的深度分析见 [Roadmap](#roadmap) 与 [已知限制](#已知限制)。

---

## 演示

> 演示 GIF 尚未录制。可先按「快速开始 → 加载示例」体验：示例 PCAP → 包列表 → 流 → AI 报告。

---

## 功能清单

### 抓包与导入

| 状态 | 功能 | 说明 |
| :--: | --- | --- |
| ✅ | 实时抓包 | Npcap/libpcap，混杂模式，snaplen 65535 |
| ✅ | 多网卡并行 | 多选网卡后共享一个停止信号 |
| ✅ | BPF 过滤 | 内核态过滤，如 `host 1.2.3.4 and port 443` |
| ✅ | 暂停 / 继续 | 空格键，抓包线程不中断 |
| ✅ | PCAP / PCAPNG 导入 | 优先调用 TShark，缺失时回退内置解析器 |
| ✅ | 导入字段完整性 | 端口、seq/ack、flags、payload 长度均已解析 |
| ✅ | 内置示例流量 | 顶部「◈ 示例」，无需 Npcap / API Key 即可加载 |
| ✅ | 批量导入 | 每 500 包推送一次，大文件不再逐包卡顿 |
| 🚧 | 导入进度与取消 | 暂无进度百分比与取消按钮 |

### 查看与检索

| 状态 | 功能 | 说明 |
| :--: | --- | --- |
| ✅ | 虚拟滚动列表 | 环形缓冲最多 50,000 条，只渲染可视区 |
| ✅ | 过滤语法 | 字段过滤 + `and` / `or` / `not` + 括号，如 `src:192.168 and (port:80 or port:443)` |
| ✅ | 排序与派生列 | 点击表头排序，含 Δ 时间、方向、网卡、协议徽章 |
| ✅ | 快捷查找 | `Ctrl+K` 搜索 IP/端口/协议/URL，`Ctrl+F` 聚焦过滤框 |
| ✅ | 标记与右键菜单 | 标记包、按字段过滤、复制连接 |
| ✅ | Expert Info 着色 | 按关键字对重传 / RST / SYN / FIN / DNS 分级着色 |
| ✅ | Hex Dump | 后端按包 ID 返回最多 2 KB 原始字节 |
| ✅ | 协议解析树 | 打开详情时按包 ID 拉取原始字节，渲染 Frame/Ethernet/IP/TCP/UDP |

### 统计与流分析

| 状态 | 功能 | 说明 |
| :--: | --- | --- |
| ✅ | 概览统计 | 总包数、总流量、平均包长、协议数 |
| ✅ | 协议分布 / Top Talkers | 前端实时计算，Top 10 主机 |
| ✅ | 带宽图 / IO Graph | 按秒统计 KB/s，按分钟统计包数 |
| ✅ | TCP 流视图 | 五元组聚合，展示 HTTP 方法/路径、TLS SNI、DNS 查询、TCP Flags |
| ✅ | Follow Stream | 从包列表或右键菜单跳转到对应流 |
| 🚧 | TCP 真实重组 | 当前拼接 `payload_preview` 文本，未处理乱序/重叠/二进制 |
| 🚧 | 重传 / 握手指标 | 后端已计算，流详情 UI 暂未展示，v1.1 补齐 |
| 🚧 | GeoIP 归属地 | v1.0 移除入口（未加载 GeoLite2 数据库），只标注内网 |

### AI 分析

| 状态 | 功能 | 说明 |
| :--: | --- | --- |
| ✅ | 流式分析报告 | 风险评分、发现列表、证据、处置建议、MITRE ID |
| ✅ | 三种分析预设 | 安全审计 / 性能诊断 / 合规检查 |
| ✅ | 多轮问答 | 携带流量上下文，保留最近 10 轮对话 |
| ✅ | 多模型提供商 | DeepSeek（默认）/ OpenAI / Ollama / 自定义 OpenAI 兼容端点 |
| ✅ | TLS 解密 | 导入 PCAP 时，配置 `SSLKEYLOGFILE` 后由 TShark 解密 TLS 应用数据 |
| ✅ | 无 Key 引导 | 未配置或 401 时直接打开设置页，并说明原因 |
| 🚧 | 分析窗口 | 仅取最近 500 个包，超大会话会截断 |
| 🚧 | 查询下推 | 计划让模型生成过滤条件回查后端，而不是把所有包塞进 Prompt |

### 工程能力

| 状态 | 功能 | 说明 |
| :--: | --- | --- |
| ✅ | 会话管理 | SQLite 保存 / 列表 / 加载 / 删除（保存最近约 1 万包） |
| ✅ | 导出 | PCAP、PCAPNG、JSON、CSV、HTML 统计报告、AI 分析报告 |
| ✅ | 主题 | 深色 / 浅色，记忆到 localStorage |
| ✅ | 运行环境自检 | 启动检测 Npcap / TShark，缺失时显示提示与下载入口 |
| ✅ | 统一错误提示 | 抓包、导入、导出、会话、AI 失败均通过顶部提示条显示 |
| 🚧 | 安装包 | 未内置 Npcap 安装器，需用户自行安装 |
| 🚧 | 测试与 CI | 6 个单元测试（存储 + 示例 PCAP 解析 + 网卡分类），无 CI |

---

## 架构

```mermaid
flowchart LR
  subgraph FE["前端 Vue 3 + Vite"]
    PL["数据包列表 / 虚拟滚动 / 过滤"]
    PD["详情面板 / 协议树 / Hex"]
    SP["统计面板 / 协议 / Top Talkers"]
    FP["流视图 / Follow Stream"]
    AP["AI 面板 / 报告 / 问答"]
    SET["设置 / 会话 / 导出"]
  end

  subgraph IPC["Tauri 2 IPC"]
    CMD["invoke 命令"]
    EVT["事件 packet / ai-token / ai-done"]
  end

  subgraph BE["Rust 后端"]
    CAP["capture.rs 抓包线程"]
    TS["tshark.rs TShark + 内置解析"]
    AN["analytics.rs 流聚合 / 指标"]
    AI["ai.rs Prompt 编排 / SSE"]
    ST["storage.rs SQLite / GeoIP"]
    CFG["config.rs AI 配置"]
  end

  NIC["网卡 / Npcap 驱动"]
  FILE[".pcap / .pcapng"]
  TSH["tshark.exe"]
  LLM["DeepSeek / OpenAI / Ollama"]

  NIC --> CAP
  CAP -->|"mpsc 通道"| EVT
  EVT --> PL
  FILE --> TS
  TSH -.->|"优先调用"| TS
  CAP --> AN
  TS --> AN
  PL --> CMD
  FP --> CMD
  AP --> CMD
  SET --> CMD
  CMD --> AN
  CMD --> ST
  CMD --> AI
  AI --> LLM
  AI --> EVT
  CFG --> AI
  AN --> CMD
```

**数据流**

1. 抓包线程在 Rust 侧解析链路层/网络层/传输层，通过 `mpsc` 通道交给 Tauri 事件循环，以 `packet` 事件推给前端。
2. 前端维护环形缓冲（50,000 条）与虚拟滚动，过滤、排序、统计均在本地完成，避免频繁 IPC。
3. 需要聚合分析时（流视图、AI 分析），前端 `invoke` 后端命令，由 `analytics.rs` 在内存中的包集合上计算。
4. AI 请求由 `ai.rs` 组装「统计 + 样例 + 深度分析」三段 Prompt，以 SSE 流式返回，逐 token 通过 `ai-token` 事件推给前端。

**技术栈**

| 层 | 选型 |
| --- | --- |
| 桌面壳 | Tauri 2（WebView2） |
| 前端 | Vue 3.5 + TypeScript + Vite 6 |
| 后端 | Rust 2021 + tokio + `pcap` 2.4 |
| 抓包 | Npcap（WinPcap API 兼容模式） |
| 解析 | TShark（可选）+ 内置 PCAP/PCAPNG 解析器 |
| 存储 | SQLite（`rusqlite` bundled） |
| AI | OpenAI 兼容 Chat Completions + SSE |

**目录结构**

```
DeepPacket/
├─ src/                          # Vue 3 前端
│  ├─ App.vue                    # 布局、抓包控制、会话、导出
│  ├─ main.ts
│  ├─ types.ts                   # 与后端一致的类型定义
│  ├─ notice.ts                  # 全局提示条
│  ├─ style.css
│  └─ components/
│     ├─ PacketList.vue          # 列表、过滤、排序、查找、右键菜单
│     ├─ PacketDetail.vue        # 协议树 + Hex Dump
│     ├─ StatsPanel.vue          # 协议分布、Top Talkers、带宽/IO 图
│     ├─ FlowPanel.vue           # TCP 流列表 + 会话详情
│     ├─ AiPanel.vue             # 流式报告 + 对话 + 报告导出
│     ├─ SettingsPanel.vue       # Provider / API Key / TLS keylog
│     └─ ToastHost.vue           # 顶部错误/成功提示
├─ src-tauri/
│  ├─ src/
│  │  ├─ main.rs
│  │  ├─ lib.rs                  # 32 个 Tauri 命令与应用状态
│  │  ├─ capture.rs              # Npcap 抓包 + 报文解析
│  │  ├─ tshark.rs               # TShark 优先，内置 PCAP/PCAPNG 解析
│  │  ├─ analytics.rs            # 流聚合、HTTP/TLS/DNS 提取、性能指标
│  │  ├─ ai.rs                   # Prompt 编排、SSE 流式解析
│  │  ├─ storage.rs              # SQLite 会话 + GeoIP
│  │  └─ config.rs               # AI 配置持久化
│  ├─ capabilities/default.json  # Tauri 权限
│  ├─ npcap-sdk/                 # Npcap SDK（链接库与头文件，含第三方许可）
│  ├─ tauri.conf.json
│  ├─ Cargo.toml
│  └─ build.rs
├─ samples/demo.pcap             # 内置示例流量（DNS/HTTP/TLS/重传）
├─ scripts/gen-demo-pcap.mjs     # 示例 PCAP 生成脚本
├─ index.html
├─ package.json
├─ vite.config.ts
└─ tsconfig.json
```

---

## 设计决策

### 为什么用 Npcap，而不是 Raw Socket 或自研驱动

**选择**：通过 `pcap` crate 绑定 Npcap 的 `wpcap.dll`，在用户态完成抓包。

**原因**

- **能拿到「不属于本机」的流量**。Windows Raw Socket 只能收到发往本机或本机转发的包，无法看到同一网段的广播、ARP、其他主机之间的会话，这对流量分析工具是硬伤。
- **BPF 在内核态过滤**。BPF 表达式在驱动层执行，不需要把全部流量拷到用户态再丢弃；在高吞吐网卡上这是可用与不可用的差别。
- **混杂模式与多网卡**。Npcap 直接暴露 libpcap 语义（promisc、snaplen、timeout、多设备列表），与 Wireshark 行为一致，用户心智成本低。
- **生态成熟**。`pcap` crate 是 libpcap 的稳定绑定，Npcap 是 Windows 上事实标准，驱动签名、Win10/11 兼容性都由上游解决。

**代价与应对**

- 需要单独安装、需要管理员权限，且只支持 Windows → 启动时已做环境自检，缺失时在顶部提示并提供下载入口。
- 安装时的「WinPcap API-compatible Mode」会影响 DLL 搜索路径，文档中明确要求勾选。
- 不追求跨平台；macOS/Linux 若要支持，应直接走 libpcap，接口层已隔离在 `capture.rs`。

> 自研 NDIS 轻量过滤驱动在理论上性能更好，但签名、蓝屏风险、版本兼容和维护成本远超一个 v0.x 项目能承受的范围。

### 为什么用固定 Prompt，而不是 RAG

**选择**：每次分析把「预聚合统计 + 按流采样的包样例 + 深度分析摘要」拼成固定模板，一次请求交给模型；不做向量化检索。

**原因**

- **数据形态不适合语义检索**。输入是结构化包记录（五元组、时间、flags、载荷预览），不是自然语言语料。向量相似度会把「同一 TCP 流的连续包」切散，而流量分析恰恰依赖时序与连接上下文。
- **上下文本来就放得下**。分析窗口是最近 500 个包，加上按连接对采样的最多 50 条样例和聚合统计，Prompt 约 6–10K token，远低于主流模型上下文上限。全量给比「检索一部分」更准。
- **固定模板可回归**。Prompt 是版本化文件，同一份 PCAP 可以跑固定用例对比输出；温度固定 0.1 并强约束 JSON 结构，减少结论漂移。RAG 会引入召回随机性，让「分析结果为什么变了」难以定位。
- **成本与隐私**。不需要 embedding 模型、向量库和额外索引文件，安装包更小，流量数据也不经过第三方检索服务。
- **真正需要的是精确查询，不是相似召回**。流量分析的下一步是让模型输出过滤/聚合表达式（如「查 10.0.0.5 与 443 端口的前 20 个流」），由后端在完整数据集上执行，再把结果回填给模型——这比 RAG 更贴合场景。

**局限**

- 超大会话只能看窗口内的数据，可能漏掉早期异常 → 计划做分层摘要（先按流/时间片摘要，再汇总），以及查询下推，而不是通用 RAG。
- 固定模板对新型协议的覆盖依赖 `analytics.rs` 的字段提取能力，需要持续补充解析器。

### 其他取舍

| 决策 | 原因 |
| --- | --- |
| Tauri 而不是 Electron | 安装包体积和内存占用低一个量级；Rust 侧直接调用 Npcap，无需 Node 原生模块 |
| SQLite 保存会话 | 单文件、零部署、事务批量写入足够支撑万级包；只存元数据和预览，不存原始字节 |
| TShark 作为可选依赖 | 有则获得 3000+ 协议与 TLS 解密，没有则回退内置解析器，保证「开箱能用」 |
| 前端做过滤/统计 | 避免每次输入都 IPC；50,000 条以内的过滤在现代浏览器里是毫秒级 |

---

## 安装

### 1. 系统要求

- Windows 10 1803+ / Windows 11（x64）
- 管理员权限（安装 Npcap、抓包时需要）

### 2. 安装依赖

| 依赖 | 版本 | 说明 |
| --- | --- | --- |
| [Node.js](https://nodejs.org) | ≥ 20 | 前端构建 |
| [Rust](https://rustup.rs) | ≥ 1.80（stable-msvc） | 后端编译 |
| Visual Studio Build Tools | 2022 | 勾选「使用 C++ 的桌面开发」，Rust MSVC 工具链需要 |
| [Npcap](https://npcap.com) | ≥ 1.79 | **安装时勾选 “Install Npcap in WinPcap API-compatible Mode”** |
| WebView2 | — | Win10 1803+ 通常已自带 |
| [Wireshark / TShark](https://www.wireshark.org) | 可选，建议安装 | 安装时勾选 TShark，并确保 `tshark` 在 `PATH` 中 |

安装完成后可在 PowerShell 中验证：

```powershell
node -v
cargo -V
tshark -v                              # 可选
Get-Service npcap                      # Npcap 驱动服务
Test-Path C:\Windows\System32\wpcap.dll
```

> 若 `wpcap.dll` 不存在或网卡列表为空，说明 Npcap 未正确安装，重新安装并选择 WinPcap 兼容模式。

### 3. 获取代码并运行

```powershell
git clone https://github.com/xianshuoxinyu/DeepPacket.git
cd DeepPacket

npm install
npm run tauri dev
```

首次运行会编译 Rust 依赖，通常需要几分钟。Vite 固定使用 `1420` 端口（`strictPort`），被占用时请先释放端口。

如果这台机器没有安装 Npcap，或暂时没有 API Key，可以点击顶部「◈ 示例」加载内置的 `samples/demo.pcap`（17 个包，含 DNS、HTTP、TLS 与一次重传），先走通列表 → 流 → AI 报告这条链路。示例 PCAP 可用 `node scripts/gen-demo-pcap.mjs` 重新生成。

### 4. 配置 AI

两种方式，任选其一：

1. **应用内配置（推荐）**：点击右上角 `⚙ 设置`，选择提供商、填入 API Key 和模型名，保存后立即生效。
2. **环境变量**：在启动应用的同一个终端中设置，然后运行 `npm run tauri dev`。

```powershell
# PowerShell
$env:DEEPSEEK_API_KEY = "sk-your-key-here"

# CMD
set DEEPSEEK_API_KEY=sk-your-key-here
```

DeepSeek API Key 可在 <https://platform.deepseek.com/api_keys> 获取（登录后从左侧「API keys」创建，创建时只显示一次）。也支持 OpenAI、本地 Ollama（无需 Key）以及任意 OpenAI 兼容端点。

`Temperature` 控制输出随机性（0–2），流量分析建议 0–0.3；`Max Tokens` 是单次回复的输出上限，设置过小会导致分析报告或 JSON 被截断，建议 2048–4096。

> 配置保存在可执行文件同目录的 `deeppacket-config.json`；开发模式下即 `src-tauri/target/debug/`。环境变量仅在配置文件中的 Key 为空时生效。

### 5. 构建安装包

```powershell
npm run tauri build
```

产物位于：

- `src-tauri/target/release/bundle/msi/`
- `src-tauri/target/release/bundle/nsis/`

> 当前安装包**不包含** Npcap 安装器，目标机器仍需自行安装 Npcap。

---

## 使用速览

| 操作 | 快捷键 |
| --- | --- |
| 开始 / 停止抓包 | 顶部「抓包 / 停止」按钮 |
| 暂停 / 继续刷新 | `Space` |
| 聚焦过滤框 | `Ctrl + F` |
| 查找数据包 | `Ctrl + K` |
| 导入 PCAP | `Ctrl + I` 或直接拖入窗口 |
| 关闭详情面板 | `Esc` |

过滤语法示例：

```
src:192.168.1.10 and port:443
proto == dns or proto == icmp
not (port:80 or port:8080)
http and not marked:true
info:example.com
```

---

## 已知限制

- **实时抓包按 1/5 采样推送 UI**：抓包进行中列表会少于后端实际包数；停止时会用后端完整缓冲替换列表，因此停止后的数量与导出 PCAP、保存会话一致。抓包进行中直接导出仍可能多于列表显示。
- **实时抓包只保留最近约 1 万包**：保存会话、导出 PCAP 受这个内存缓冲上限约束。
- **会话加载的包不保留原始字节**：SQLite 只存元数据与载荷预览，这些包的协议树 / Hex Dump 不可用。
- **TCP 流重组仍是预览拼接**：不是按 seq 区间合并、去重的真实字节流。
- **GeoIP 与反向 DNS 已移出 v1.0 界面**：相关命令仍在，但未加载 GeoLite2 数据库、未实现 PTR 查询，避免出现永远为空的入口。
- **AI 只分析最近 500 个包**：超大会话的早期流量不会进入上下文。
- **蓝牙能力仅限 PAN**：只能抓取 `Bluetooth Device (Personal Area Network)` 适配器上的 IP 流量（蓝牙网络共享/PAN），不具备 HCI、BLE 广播、GATT 等蓝牙协议抓包能力。
- **仅 Windows**：Npcap、注册表、路径语义均按 Windows 实现。

---

## Roadmap

### v0.2 — 正确性与可用性（已完成）

- [x] 统一解析字段：TShark 与内置解析器补齐端口、seq/ack、flags、payload 长度
- [x] 详情面板协议树：改为按包 ID 后端拉取原始字节
- [x] 启动环境自检：Npcap / TShark 缺失时在 UI 提示并提供下载入口
- [x] 统一错误提示：顶部提示条替换散落的 `console.error`
- [x] 导入批量推送（每 500 包）+ 内置示例 PCAP
- [x] 无 API Key / 401 时自动打开设置页
- [ ] 去掉实时抓包的 1/5 采样，改为背压或全量推送
- [ ] 导入进度百分比与取消按钮

### v0.3 — 分析深度

- [ ] 真正的 TCP 流重组：seq 区间合并、重传/重叠去重、双向字节流
- [ ] 加载 GeoLite2-City，启用归属地查询
- [ ] 实时抓包接入 TShark 富化（或实现 HTTP/2、QUIC、WebSocket、gRPC 解析）
- [ ] 反向 DNS（PTR）与 DNS 响应码统计
- [ ] 规则/告警引擎：端口扫描、Beaconing、明文凭据、异常外联
- [ ] AI 查询下推：模型生成过滤表达式，后端在完整数据集上执行后回填

### v1.0 — 产品化

- [ ] 安装包内置 Npcap 静默安装与检测
- [ ] 流式解析超大 PCAP（GB 级），内存占用可控
- [ ] 代码签名、自动更新、崩溃上报（可选、可关闭）
- [ ] 解析器与 AI Prompt 的回归测试 + CI
- [ ] 中英文界面
- [ ] macOS / Linux 支持（切换 libpcap 后端）

---

## License

本项目使用 MIT License，详见 [LICENSE](LICENSE)。

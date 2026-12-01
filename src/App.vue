<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { open, save } from '@tauri-apps/plugin-dialog'
import { open as openExternal } from '@tauri-apps/plugin-shell'
import type { Packet, ExportReport } from './types'
import { notify, notifyError } from './notice'
import ToastHost from './components/ToastHost.vue'
import PacketList from './components/PacketList.vue'
import AiPanel from './components/AiPanel.vue'
import PacketDetail from './components/PacketDetail.vue'
import StatsPanel from './components/StatsPanel.vue'
import FlowPanel from './components/FlowPanel.vue'
import SettingsPanel from './components/SettingsPanel.vue'

const interfaces = ref<string[]>([])
const selectedInterfaces = ref<string[]>([])
const showIfaceDropdown = ref(false)
const isCapturing = ref(false)
const isStopping = ref(false)
const bpfFilter = ref('')
const packets = ref<Packet[]>([])
const filterText = ref('')
const isAiAnalyzing = ref(false)
const selectedPacket = ref<Packet | null>(null)
const activeTab = ref<'packets' | 'stats' | 'flows'>('packets')
const flowRefreshKey = ref(0)
const isImporting = ref(false)
const isPaused = ref(false)
const packetRate = ref(0)
const showSettings = ref(false)
const droppedPackets = ref(0)
const RING_BUFFER_MAX = 50000

interface EnvStatus { npcap: boolean; tshark: boolean }
const env = ref<EnvStatus | null>(null)
const envChecking = ref(false)
const isSampleLoading = ref(false)

async function checkEnv() {
  envChecking.value = true
  try {
    env.value = await invoke<EnvStatus>('check_environment')
    interfaces.value = await invoke<string[]>('get_interfaces')
  } catch (_) {
    env.value = { npcap: false, tshark: false }
  } finally {
    envChecking.value = false
  }
}

async function openNpcap() {
  try { await openExternal('https://npcap.com/#download') }
  catch (e) { notifyError(e, '打开下载页失败') }
}

async function ensureStopped() {
  if (!isCapturing.value) return
  try { await invoke('stop_capture') } catch (_) {}
  isCapturing.value = false
}

async function loadSample() {
  if (isSampleLoading.value || isImporting.value) return
  await ensureStopped()
  isSampleLoading.value = true
  isImporting.value = true
  packets.value = []
  try {
    const n = await invoke<number>('load_sample_pcap')
    notify('success', `示例流量已加载：${n} 个数据包`)
  } catch (e) {
    notifyError(e, '加载示例失败')
  } finally {
    isImporting.value = false
    isSampleLoading.value = false
  }
}

// 逐包 unshift 5 万级数组会在高包率下拖死主线程，
// 这里每 100ms 批量合并一次；停止时把已到达的包刷出去。
let pendingPackets: Packet[] = []
let flushTimer: number | null = null
function flushPackets() {
  if (flushTimer !== null) { clearTimeout(flushTimer); flushTimer = null }
  if (pendingPackets.length === 0) return
  const batch = pendingPackets
  pendingPackets = []
  // batch 是旧 → 新，反转后拼到最前，保证最新包在顶部
  const merged = batch.reverse().concat(packets.value)
  if (merged.length > RING_BUFFER_MAX) {
    droppedPackets.value += merged.length - RING_BUFFER_MAX
    merged.length = RING_BUFFER_MAX
  }
  packets.value = merged
}

let rateTimer: number | null = null
let rateWindow: number[] = []
function startRateMeter() {
  rateTimer = window.setInterval(() => {
    const now = Date.now(); rateWindow = rateWindow.filter(t => now - t < 2000)
    packetRate.value = Math.round(rateWindow.length / 2)
  }, 1000)
}

type Theme = 'dark' | 'light'
const theme = ref<Theme>('dark')
function toggleTheme() { theme.value = theme.value === 'dark' ? 'light' : 'dark'; document.documentElement.className = theme.value; localStorage.setItem('theme', theme.value) }

onMounted(async () => {
  const saved = localStorage.getItem('theme') as Theme | null
  if (saved) { theme.value = saved; document.documentElement.className = saved } else { document.documentElement.className = 'dark' }
  await checkEnv()
  const unlisten = await listen<Packet>('packet', (event) => {
    if (isPaused.value) return
    pendingPackets.push(event.payload)
    rateWindow.push(Date.now())
    if (flushTimer === null) flushTimer = window.setTimeout(flushPackets, 100)
  })
  // 导入/加载会话按批到达，直接合并；导入前列表已清空
  const unlistenImport = await listen<Packet[]>('import-batch', (event) => {
    const batch = event.payload
    if (!batch.length) return
    packets.value = batch.slice().reverse().concat(packets.value).slice(0, RING_BUFFER_MAX)
  })
  startRateMeter()
  onUnmounted(() => {
    unlisten()
    unlistenImport()
    if (rateTimer) clearInterval(rateTimer)
    if (flushTimer !== null) clearTimeout(flushTimer)
  })
})

function onKeydown(e: KeyboardEvent) {
  // 设置面板打开时禁用全局快捷键，避免在输入模型名/Key 时误触 Ctrl+I、Ctrl+K 等
  if (showSettings.value) return
  if ((e.ctrlKey || e.metaKey) && (e.key === 'w' || e.key === 'W')) { e.preventDefault(); return }
  if (e.code === 'Space' && !(e.target instanceof HTMLInputElement)) { e.preventDefault(); isPaused.value = !isPaused.value }
  if (e.code === 'Escape') { selectedPacket.value = null }
  if ((e.ctrlKey || e.metaKey) && e.key === 'f') { e.preventDefault(); (document.querySelector('.packet-toolbar input') as HTMLInputElement)?.focus() }
  if ((e.ctrlKey || e.metaKey) && e.key === 'i') { importPcap() }
  if ((e.ctrlKey || e.metaKey) && e.key === 'k') { e.preventDefault(); window.dispatchEvent(new Event('find-packet')) }
}
onMounted(() => window.addEventListener('keydown', onKeydown))
onUnmounted(() => window.removeEventListener('keydown', onKeydown))

let dc = 0; const isDragOver = ref(false)
function onDragEnter(e: DragEvent) { dc++; isDragOver.value = true; e.preventDefault() }
function onDragLeave(e: DragEvent) { dc--; if (dc === 0) isDragOver.value = false; e.preventDefault() }
function onDragOver(e: DragEvent) { e.preventDefault() }
async function onDrop(e: DragEvent) {
  e.preventDefault(); isDragOver.value = false; dc = 0
  const file = e.dataTransfer?.files[0]
  if (!file) return
  if (!file.name.match(/\.(pcap|pcapng)$/i)) {
    notify('error', '目前仅支持 .pcap / .pcapng 文件')
    return
  }
  await ensureStopped()
  isImporting.value = true; packets.value = []
  try {
    // 使用 file.path（Tauri 拖拽 API 提供的完整路径）而非 file.name
    const filePath = (file as any).path || file.name
    await invoke<number>('import_pcap', { path: filePath })
  } catch (e) {
    notifyError(e, '导入失败')
  } finally {
    isImporting.value = false
  }
}

async function toggleCapture() {
  if (isStopping.value) return
  try {
    if (isCapturing.value) {
      isStopping.value = true
      try {
        const list = await invoke<Packet[]>('stop_capture')
        isCapturing.value = false
        // 实时列表按 1/5 采样推送，停止后用后端完整缓冲覆盖，保证与导出/保存一致
        pendingPackets = []
        if (flushTimer !== null) { clearTimeout(flushTimer); flushTimer = null }
        if (list.length) {
          packets.value = list.slice().reverse().slice(0, RING_BUFFER_MAX)
        }
        droppedPackets.value = 0
      } finally {
        isStopping.value = false
      }
    } else {
      if (selectedInterfaces.value.length === 0) {
        notify('error', env.value && !env.value.npcap ? '未检测到 Npcap，无法实时抓包' : '请先选择网卡')
        return
      }
      if (selectedInterfaces.value.length > 1) {
        const count = await invoke<number>('start_multi_capture', { interfaces: selectedInterfaces.value, bpfFilter: bpfFilter.value || null })
        if (count === 0) throw new Error('没有网卡启动成功')
      } else {
        await invoke('start_capture', { interface: selectedInterfaces.value[0], bpfFilter: bpfFilter.value || null })
      }
      isCapturing.value = true
      isPaused.value = false
      // 新一轮抓包：清掉示例/导入/上一次抓包的数据，避免和实时流量混在一起
      pendingPackets = []
      if (flushTimer !== null) { clearTimeout(flushTimer); flushTimer = null }
      packets.value = []
      droppedPackets.value = 0
      selectedPacket.value = null
      filterText.value = ''
      flowRefreshKey.value++
      window.dispatchEvent(new Event('clear-marks'))
    }
  } catch (e) { notifyError(e, '抓包失败') }
}
function toggleInterface(iface: string) {
  const idx = selectedInterfaces.value.indexOf(iface)
  if (idx >= 0) { selectedInterfaces.value.splice(idx, 1) } else { selectedInterfaces.value.push(iface) }
}

// 点击外部关闭网卡下拉框
onMounted(() => window.addEventListener('click', () => showIfaceDropdown.value = false))

async function importPcap() {
  try {
    const selected = await open({ multiple: false, filters: [{ name: '抓包文件', extensions: ['pcap','pcapng'] }] })
    if (!selected) return
    await ensureStopped()
    isImporting.value = true
    packets.value = []
    const count = await invoke<number>('import_pcap', { path: selected })
    notify('success', `导入完成：${count} 个数据包`)
  } catch (e) {
    notifyError(e, '导入失败')
  } finally {
    isImporting.value = false
  }
}

// 会话管理
interface SessionRecord { id: number; name: string; packet_count: number; total_bytes: number; created_at: string }
const sessions = ref<SessionRecord[]>([])
const showSessionMenu = ref(false)
const sessionLoading = ref(false)
async function loadSessions() {
  sessionLoading.value = true
  try { sessions.value = await invoke<SessionRecord[]>('list_sessions') } catch (_) { sessions.value = [] }
  sessionLoading.value = false
}
async function saveCurrentSession() {
  if (isCapturing.value) notify('info', '抓包进行中，保存的是后端完整缓冲，可能多于列表显示')
  const name = `session_${new Date().toLocaleString()}`
  try {
    const id = await invoke<number>('save_session', { name })
    notify('success', `会话已保存（ID ${id}）`)
    await loadSessions()
  } catch (e) {
    notifyError(e, '保存会话失败')
  }
  showSessionMenu.value = false
}
async function loadSessionById(id: number) {
  showSessionMenu.value = false
  await ensureStopped()
  packets.value = []
  try {
    const n = await invoke<number>('load_session', { sessionId: id })
    activeTab.value = 'packets'
    notify('success', `已加载 ${n} 个数据包`)
  } catch (e) {
    notifyError(e, '加载会话失败')
  }
}
async function deleteSessionById(id: number) {
  try {
    await invoke('delete_session', { sessionId: id })
    await loadSessions()
    notify('success', '会话已删除')
  } catch (e) {
    notifyError(e, '删除会话失败')
  }
}
function toggleSessionMenu() {
  showSessionMenu.value = !showSessionMenu.value
  if (showSessionMenu.value) loadSessions()
}

const analysisPreset = ref<string>('')
function requestAiAnalysis(preset?: string) {
  if (isAiAnalyzing.value || packets.value.length === 0) return
  analysisPreset.value = preset || ''
  isAiAnalyzing.value = true
}
function onRunAnalysis(preset: string) {
  requestAiAnalysis(preset)
}
function onFollowStream(pkt: Packet) {
  // 切换到流 Tab 并自动打开该流
  activeTab.value = 'flows'
  flowRefreshKey.value++
  // 通过事件通知 FlowPanel 自动打开对应流
  // 暂用 setTimeout 等待 FlowPanel 重新加载
  setTimeout(() => {
    window.dispatchEvent(new CustomEvent('follow-stream', { detail: { src: pkt.src, srcPort: pkt.src_port, dst: pkt.dst, dstPort: pkt.dst_port } }))
  }, 300)
}
function selectPacket(pkt: Packet) { selectedPacket.value = pkt }
function closeDetail() { selectedPacket.value = null }

const ifaceLabel = computed(() => {
  if (selectedInterfaces.value.length === 0) return '未选择网卡'
  if (selectedInterfaces.value.length === 1) {
    const name = selectedInterfaces.value[0]
    // 只取人类可读部分（" — " 之前）
    const short = name.split(' — ')[0] || name
    return short.length > 24 ? short.slice(0, 24) + '…' : short
  }
  // 多个网卡：显示第一个的名称 + 剩余计数
  const first = selectedInterfaces.value[0]
  const short = first.split(' — ')[0] || first
  const label = short.length > 18 ? short.slice(0, 18) + '…' : short
  return `${label} +${selectedInterfaces.value.length - 1}`
})
const showExportMenu = ref(false)
async function exportReport(format?: string) {
  try {
    if (!format) { showExportMenu.value = !showExportMenu.value; return }
    showExportMenu.value = false
    if (isCapturing.value) notify('info', '抓包进行中，导出的是后端完整缓冲，可能多于列表显示')

    const formatMap: Record<string, { name: string; ext: string[] }> = {
      pcap:   { name: 'PCAP 文件', ext: ['pcap'] },
      pcapng: { name: 'PCAPNG 文件', ext: ['pcapng'] },
      json:   { name: 'JSON 文件', ext: ['json'] },
      csv:    { name: 'CSV 文件', ext: ['csv'] },
      html:   { name: 'HTML 报告', ext: ['html'] },
    }
    const fmt = formatMap[format] || formatMap.pcap
    const filePath: string | null = await save({
      filters: [{ name: fmt.name, extensions: fmt.ext }],
      defaultPath: `deeppacket-export-${Date.now()}.${fmt.ext[0]}`
    })
    if (!filePath) return

    if (format === 'json') {
      await invoke('export_json', { path: filePath })
    } else if (format === 'csv') {
      await invoke('export_csv', { path: filePath })
    } else if (format === 'html') {
      // 导出 HTML 报告
      const pc: Record<string,number> = {}; packets.value.forEach(p => { pc[p.protocol] = (pc[p.protocol] || 0) + 1 })
      const ic: Record<string,number> = {}; packets.value.forEach(p => { ic[p.src] = (ic[p.src] || 0) + 1; ic[p.dst] = (ic[p.dst] || 0) + 1 })
      const topTalkers = Object.entries(ic).sort((a,b)=>b[1]-a[1]).slice(0,10)
      const ts = new Date().toLocaleString()
      const protoBars = Object.entries(pc).sort((a,b)=>b[1]-a[1]).map(([p,c]) =>
        `<div style="display:flex;align-items:center;gap:8px;margin:4px 0">
          <span style="width:60px;font-weight:600">${p}</span>
          <div style="flex:1;height:16px;background:#eef0f2;border-radius:4px;overflow:hidden">
            <div style="height:100%;width:${(c/packets.value.length*100).toFixed(1)}%;background:#5b7cfa;border-radius:4px"></div>
          </div>
          <span style="width:40px;text-align:right">${c}</span>
          <span style="width:40px;color:#8e9198">${(c/packets.value.length*100).toFixed(1)}%</span>
        </div>`
      ).join('')
      const talkerRows = topTalkers.map(([ip,c],i) =>
        `<tr${i%2===1?' style="background:#f6f8fa"':''}><td style="padding:4px 8px">#${i+1}</td><td style="padding:4px 8px;font-family:monospace">${ip}</td><td style="padding:4px 8px;text-align:right">${c}</td></tr>`
      ).join('')
      const html = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>DeepPacket 报告</title></head>
<body style="font-family:-apple-system,system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 20px;color:#1c1e22">
  <h1 style="font-size:22px;border-bottom:2px solid #5b7cfa;padding-bottom:8px">DeepPacket 抓包报告</h1>
  <p style="color:#5f636a">导出时间: ${ts} | 共 ${packets.value.length} 个数据包</p>
  <h2 style="font-size:16px;margin-top:24px">概览</h2>
  <table style="width:100%;border-collapse:collapse">
    <tr><td style="padding:6px 0"><strong>总包数</strong></td><td>${packets.value.length}</td>
        <td style="padding:6px 0"><strong>总流量</strong></td><td>${(packets.value.reduce((s,p)=>s+p.length,0)/1024).toFixed(1)} KB</td></tr>
    <tr><td style="padding:6px 0"><strong>协议数</strong></td><td>${Object.keys(pc).length}</td>
        <td style="padding:6px 0"><strong>平均包长</strong></td><td>${packets.value.length ? Math.round(packets.value.reduce((s,p)=>s+p.length,0)/packets.value.length) : 0} 字节</td></tr>
  </table>
  <h2 style="font-size:16px;margin-top:24px">协议分布</h2>${protoBars}
  <h2 style="font-size:16px;margin-top:24px">最活跃主机</h2>
  <table style="width:100%;border-collapse:collapse;border:1px solid #d8dbdf">
    <tr style="background:#f6f8fa"><th style="padding:6px 8px;text-align:left">排名</th><th style="padding:6px 8px;text-align:left">IP</th><th style="padding:6px 8px;text-align:right">数据包数</th></tr>${talkerRows}</table>
  <p style="color:#8e9198;font-size:12px;margin-top:32px">由 DeepPacket AI 生成</p>
</body></html>`
      await invoke('write_file', { path: filePath, content: html })
    } else {
      // 导出 PCAP/PCAPNG 文件（Wireshark 兼容）
      await invoke('export_pcap', { path: filePath })
    }
    notify('success', '导出完成')
  } catch (e) {
    notifyError(e, '导出失败')
  }
}

const stats = computed(() => { const pc: Record<string,number> = {}; packets.value.forEach(p => { pc[p.protocol] = (pc[p.protocol]||0)+1 }); return { total: packets.value.length, protocols: Object.entries(pc).sort((a,b)=>b[1]-a[1]).slice(0,5), protoCount: pc } })
const totalBytes = computed(() => packets.value.reduce((s,p) => s + p.length, 0))
const capIndicator = computed(() => { if (isCapturing.value && isPaused.value) return { color: 'var(--orange)', text: '已暂停' }; if (isCapturing.value) return { color: 'var(--green)', text: '抓包中' }; return { color: 'var(--text-muted)', text: '已停止' } })
</script>

<template>
  <div class="app" @dragenter="onDragEnter" @dragleave="onDragLeave" @dragover="onDragOver" @drop="onDrop">
    <div v-if="isDragOver" class="drop-overlay"><div class="drop-hint">📂 释放以导入 PCAP 文件</div></div>
    <header class="topbar">
      <div class="logo"><div class="icon">◇</div>DeepPacket</div>
      <div class="iface-dropdown" @click.stop>
        <button class="btn iface-btn" :disabled="isCapturing" @click="showIfaceDropdown = !showIfaceDropdown">
          <span class="iface-label">{{ ifaceLabel }}</span>
          <span class="iface-arrow">▾</span>
        </button>
        <div class="iface-menu" v-if="showIfaceDropdown" @click.stop>
          <div class="iface-hint">{{ interfaces.length === 0 ? '未检测到网卡，请检查 Npcap' : '物理网卡优先；[虚拟] 虚拟/隧道，[蓝牙 PAN] 蓝牙网络共享' }}</div>
          <label class="iface-option" v-for="iface in interfaces" :key="iface" @click.stop>
            <input type="checkbox" :value="iface" v-model="selectedInterfaces" :disabled="isCapturing" />
            <span class="iface-name">{{ iface }}</span>
          </label>
          <div class="iface-actions" v-if="interfaces.length > 1">
            <button class="iface-action-btn" @click="selectedInterfaces.length === interfaces.length ? selectedInterfaces = [] : selectedInterfaces = [...interfaces]">全选</button>
            <button class="iface-action-btn" @click="selectedInterfaces = interfaces.length ? [interfaces[0]] : []">单选首个</button>
          </div>
        </div>
      </div>
      <input v-model="bpfFilter" class="bpf-input" :disabled="isCapturing" placeholder="BPF: host 1.2.3.4 or port 80" />
      <button class="btn" :class="isCapturing ? 'btn-danger' : 'btn-primary'" :disabled="isStopping" @click="toggleCapture">{{ isStopping ? '停止中…' : isCapturing ? '■ 停止' : '▶ 抓包' }}</button>
      <button class="btn" :disabled="isImporting" @click="importPcap">▣ 导入</button>
      <button class="btn" :disabled="isImporting || isCapturing" @click="loadSample" title="加载内置示例流量">◈ 示例</button>
      <span class="topbar-sep"></span>
      <div class="tab-group">
        <button class="btn" :class="{ active: activeTab === 'packets' }" @click="activeTab = 'packets'">数据包</button>
        <button class="btn" :class="{ active: activeTab === 'stats' }" @click="activeTab = 'stats'">统计</button>
        <button class="btn" :class="{ active: activeTab === 'flows' }" @click="activeTab = 'flows'; flowRefreshKey++">流</button>
      </div>
      <span class="topbar-sep"></span>
      <div class="spacer"></div>
      <button class="btn" :disabled="packets.length === 0 || isAiAnalyzing" @click="requestAiAnalysis()">✦ AI 分析</button>
      <div class="export-dropdown" @click.stop>
        <button class="btn" :disabled="packets.length === 0" @click="showExportMenu = !showExportMenu">⇩ 导出</button>
        <div class="export-menu" v-if="showExportMenu" @click.stop>
          <div class="export-item" @click="exportReport('pcap')">PCAP (Wireshark)</div>
          <div class="export-item" @click="exportReport('pcapng')">PCAPNG</div>
          <div class="export-item" @click="exportReport('json')">JSON</div>
          <div class="export-item" @click="exportReport('csv')">CSV</div>
          <div class="export-item" @click="exportReport('html')">HTML 统计报告</div>
        </div>
      </div>
      <button class="btn" @click="packets = []; droppedPackets = 0" :disabled="packets.length === 0">清空</button>
      <div class="session-dropdown" @click.stop>
        <button class="btn" @click="toggleSessionMenu">☰ 会话</button>
        <div class="session-menu" v-if="showSessionMenu" @click.stop>
          <div class="session-menu-item" @click="saveCurrentSession" title="实时抓包仅保留最近约 1 万包">保存会话</div>
          <div class="session-tip">实时抓包仅保存最近约 1 万包</div>
          <div class="session-divider"></div>
          <div v-if="sessionLoading" class="session-menu-item" style="color:var(--text-dim);cursor:default">加载中...</div>
          <div v-else-if="sessions.length === 0" class="session-menu-item" style="color:var(--text-dim);cursor:default">暂无已保存会话</div>
          <div v-for="s in sessions" :key="s.id" class="session-menu-item session-saved">
            <span class="session-name" @click="loadSessionById(s.id)">{{ s.name }}</span>
            <span class="session-info">{{ s.packet_count }} 包</span>
            <span class="session-del" @click.stop="deleteSessionById(s.id)">✕</span>
          </div>
        </div>
      </div>
      <button class="btn" @click="showSettings = true" title="AI 设置">⚙ 设置</button>
      <button class="btn btn-theme" @click="toggleTheme">{{ theme === 'dark' ? '☀' : '🌙' }}</button>
    </header>

    <div v-if="env && !env.npcap" class="env-banner env-error">
      <span class="env-text">未检测到 Npcap，实时抓包不可用。安装后重启应用，或先加载示例 / 导入 PCAP。</span>
      <button class="env-btn" @click="openNpcap">下载 Npcap</button>
      <button class="env-btn" :disabled="envChecking" @click="checkEnv">{{ envChecking ? '检测中…' : '重新检测' }}</button>
    </div>
    <div v-else-if="env && !env.tshark" class="env-banner env-warn">
      <span class="env-text">未检测到 TShark，导入 PCAP 时将使用内置解析器，协议识别较少。</span>
      <button class="env-btn" :disabled="envChecking" @click="checkEnv">{{ envChecking ? '检测中…' : '重新检测' }}</button>
    </div>

    <div class="main-layout">
      <PacketList v-show="activeTab === 'packets'" :packets="packets" :filter-text="filterText" @update:filter-text="filterText = $event" :stats="stats" :is-analyzing="isAiAnalyzing" @select-packet="selectPacket" @run-analysis="onRunAnalysis" @follow-stream="onFollowStream" />
      <StatsPanel v-show="activeTab === 'stats'" :packets="packets" />
      <FlowPanel v-show="activeTab === 'flows'" :refresh-key="flowRefreshKey" />
      <AiPanel :packets="packets" :is-analyzing="isAiAnalyzing" :preset="analysisPreset" @finish-analyze="isAiAnalyzing = false; analysisPreset = ''" @need-config="showSettings = true" />
    </div>
    <footer class="statusbar">
      <span class="dot" :style="{ background: capIndicator.color }"></span><strong :style="{ color: capIndicator.color }">{{ capIndicator.text }}</strong>
      <span class="sep"></span><span>数据包 <strong>{{ packets.length }}</strong></span>
      <span class="sep"></span><span>{{ (totalBytes / 1024).toFixed(1) }} KB</span>
      <span class="sep"></span><span>{{ packetRate }} 包/秒</span>
      <span v-if="droppedPackets > 0" class="sep"></span><span v-if="droppedPackets > 0" style="color:var(--orange)">⚠ 已丢弃 {{ droppedPackets }} 包</span>
      <span class="sep"></span>
      <span v-if="isPaused" style="color:var(--orange);font-weight:600">⏸ 已暂停</span>
      <span v-else-if="isImporting" style="color:var(--accent)">📥 正在导入...</span>
      <span v-else class="hint">空格暂停 · Ctrl+F 搜索 · Ctrl+I 导入</span>
    </footer>
    <PacketDetail v-if="selectedPacket" :key="selectedPacket.id" :packet="selectedPacket" @close="closeDetail" />
    <SettingsPanel v-if="showSettings" @close="showSettings = false" />
    <ToastHost />
  </div>
</template>

<style scoped>
.env-banner {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 6px 12px;
  font-size: 11px;
  border-bottom: 1px solid var(--border);
  flex-shrink: 0;
}
.env-error { background: var(--red-bg); color: var(--red); }
.env-warn { background: var(--orange-bg); color: var(--orange); }
.env-text { flex: 1; }
.env-btn {
  border: 1px solid currentColor;
  background: transparent;
  color: inherit;
  border-radius: 4px;
  padding: 2px 8px;
  font-size: 10px;
  cursor: pointer;
  font-family: inherit;
  white-space: nowrap;
}
.env-btn:hover { background: color-mix(in srgb, currentColor 10%, transparent); }
.env-btn:disabled { opacity: 0.5; cursor: default; }
.session-tip { font-size: 10px; color: var(--text-dim); padding: 0 12px 6px; }
</style>

<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, watch, nextTick } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import type { Packet } from '../types'

const props = defineProps<{ packets: Packet[]; filterText: string; stats: { total: number; protocols: [string, number][] }; isAnalyzing: boolean }>()
const emit = defineEmits<{ 'update:filterText': [value: string]; 'selectPacket': [pkt: Packet]; 'runAnalysis': [preset: string]; 'followStream': [pkt: Packet] }>()

// ════════════════════════════════════════
// 增强过滤引擎：支持 and / or / not 逻辑组合
// ════════════════════════════════════════

interface FilterToken {
  type: 'field' | 'keyword' | 'logic' | 'lparen' | 'rparen'
  value: string
  field?: string
  op?: string
}

function tokenize(filter: string): FilterToken[] {
  const tokens: FilterToken[] = []
  const regex = /\s*(\(|\)|\bAND\b|\bOR\b|\bNOT\b|\band\b|\bor\b|\bnot\b|[^()\s]+(?:\s*[^()\s]+)*?)(?=\s*(?:\(|\)|\bAND\b|\bOR\b|\bNOT\b|\band\b|\bor\b|\bnot\b|$))/g
  let match
  while ((match = regex.exec(filter)) !== null) {
    const raw = match[1].trim()
    if (!raw) continue
    const lower = raw.toLowerCase()
    if (lower === 'and' || lower === 'or' || lower === 'not') {
      tokens.push({ type: 'logic', value: lower })
    } else if (raw === '(') {
      tokens.push({ type: 'lparen', value: raw })
    } else if (raw === ')') {
      tokens.push({ type: 'rparen', value: raw })
    } else {
      const fieldMatch = raw.match(/^(src|dst|port|proto|protocol|http|tls|dns|info|payload|marked|tcp\.port|udp\.port)(==|!=|:)(.+)$/i)
      if (fieldMatch) {
        tokens.push({ type: 'field', value: raw, field: fieldMatch[1].toLowerCase(), op: fieldMatch[2] })
      } else {
        tokens.push({ type: 'keyword', value: raw.toLowerCase() })
      }
    }
  }
  return tokens
}

function evalCondition(p: Packet, token: FilterToken): boolean {
  if (token.type === 'keyword') {
    const kw = token.value
    return p.src.toLowerCase().includes(kw)
      || p.dst.toLowerCase().includes(kw)
      || p.protocol.toLowerCase().includes(kw)
      || p.info.toLowerCase().includes(kw)
      || p.payload_preview.toLowerCase().includes(kw)
  }
  if (token.type === 'field' && token.field && token.op) {
    const val = token.value.split(token.op!)[1]?.trim().toLowerCase() ?? ''
    const isNeq = token.op === '!='
    const field = token.field
    let result = false
    if (field === 'src') result = p.src.toLowerCase().includes(val)
    else if (field === 'dst') result = p.dst.toLowerCase().includes(val)
    else if (field === 'port') result = p.src_port.toString() === val || p.dst_port.toString() === val
    else if (field === 'proto' || field === 'protocol') result = p.protocol.toLowerCase() === val
    else if (field === 'http') result = p.protocol === 'HTTP' || p.info.toLowerCase().includes('get ') || p.info.toLowerCase().includes('post ') || p.info.toLowerCase().includes('http')
    else if (field === 'tls') result = p.protocol === 'TLS' || p.info.toLowerCase().includes('tls')
    else if (field === 'dns') result = p.protocol === 'DNS' || p.info.toLowerCase().includes('dns ')
    else if (field === 'info') result = p.info.toLowerCase().includes(val)
    else if (field === 'payload') result = p.payload_preview.toLowerCase().includes(val)
    else if (field === 'marked') return markedIds.value.has(p.id) === (val === 'true' || val === '1')
    else if (field === 'tcp.port' || field === 'udp.port') result = p.src_port.toString() === val || p.dst_port.toString() === val
    if (isNeq) return !result
    return result
  }
  return false
}

function evalTokens(tokens: FilterToken[], p: Packet): boolean {
  let pos = 0
  function parseOr(): boolean {
    let result = parseAnd()
    while (pos < tokens.length && tokens[pos].type === 'logic' && tokens[pos].value === 'or') {
      pos++; result = result || parseAnd()
    }
    return result
  }
  function parseAnd(): boolean {
    let result = parseNot()
    while (pos < tokens.length && tokens[pos].type === 'logic' && tokens[pos].value === 'and') {
      pos++; result = result && parseNot()
    }
    return result
  }
  function parseNot(): boolean {
    if (pos < tokens.length && tokens[pos].type === 'logic' && tokens[pos].value === 'not') {
      pos++; return !parseNot()
    }
    return parseAtom()
  }
  function parseAtom(): boolean {
    if (pos >= tokens.length) return false
    const token = tokens[pos]
    if (token.type === 'lparen') {
      pos++; const result = parseOr()
      if (pos < tokens.length && tokens[pos].type === 'rparen') pos++
      return result
    }
    pos++; return evalCondition(p, token)
  }
  return parseOr()
}

function matchesFilter(p: Packet, f: string): boolean {
  const trimmed = f.trim()
  if (!trimmed) return true
  const hasLogic = /\b(AND|OR|NOT|and|or|not)\b/.test(trimmed) || trimmed.includes('(') || trimmed.includes(')')
  if (hasLogic) {
    const tokens = tokenize(trimmed)
    return evalTokens(tokens, p)
  }
  const f_lower = trimmed.toLowerCase()
  if (f_lower.startsWith('!')) { return !matchesFilter(p, f_lower.slice(1).trim()) }
  const fieldMatch = f_lower.match(/^(src|dst|port|proto|protocol|http|tls|dns|info|payload|marked|tcp\.port|udp\.port)(==|!=|:)(.+)$/)
  if (fieldMatch) {
    const [, field, op, val] = fieldMatch
    return evalCondition(p, { type: 'field', value: f_lower, field, op })
  }
  return p.src.toLowerCase().includes(f_lower) || p.dst.toLowerCase().includes(f_lower)
    || p.protocol.toLowerCase().includes(f_lower) || p.info.toLowerCase().includes(f_lower)
    || p.payload_preview.toLowerCase().includes(f_lower)
}

// ════════════════════════════════════════
// Expert Info 着色规则
// ════════════════════════════════════════
function getExpertLevel(p: Packet): string {
  const info = p.info.toLowerCase()
  const pv = p.payload_preview.toLowerCase()
  // Error level: retransmission, RST
  if (info.includes('retransmission') || info.includes('retr') || info.includes('[rst]')) return 'error'
  if (pv.includes('retransmission')) return 'error'
  // Warning level: SYN without ACK (SYN-only), FIN
  if (info.includes('[syn]') && !info.includes('ack')) return 'warning'
  if (info.includes('[fin')) return 'warning'
  // Note level: DNS, ICMP
  if (p.protocol === 'DNS' || p.protocol === 'ICMP') return 'note'
  return ''
}

// ════════════════════════════════════════
// Delta Time 分析
// ════════════════════════════════════════
function parseTs(ts: string): number {
  const parts = ts.split(':')
  if (parts.length < 3) return 0
  const h = parseInt(parts[0]) || 0
  const m = parseInt(parts[1]) || 0
  const sp = parts[2].split('.')
  const s = parseInt(sp[0]) || 0
  const ms = parseInt(sp[1]) || 0
  return h * 3600000 + m * 60000 + s * 1000 + ms
}

const deltaMap = computed(() => {
  const map = new Map<number, string>()
  const list = filtered.value
  for (let i = 1; i < list.length; i++) {
    const diff = parseTs(list[i].timestamp) - parseTs(list[i - 1].timestamp)
    if (diff >= 0) {
      map.set(list[i].id, diff < 1 ? '<1ms' : diff >= 1000 ? (diff / 1000).toFixed(1) + 's' : diff + 'ms')
    } else {
      map.set(list[i].id, '')
    }
  }
  return map
})

// ════════════════════════════════════════
// 流量方向 (→ 出站 / ← 入站)
// ════════════════════════════════════════
function getDirection(p: Packet): string {
  if (p.src_port === 0 && p.dst_port === 0) return '—'
  // 知名端口 < 1024 通常是服务端
  if (p.dst_port > 0 && p.dst_port < 1024 && (p.src_port === 0 || p.src_port >= 1024)) return '→'
  if (p.src_port > 0 && p.src_port < 1024 && (p.dst_port === 0 || p.dst_port >= 1024)) return '←'
  // 回退：端口号较大的一方通常是客户端
  if (p.src_port > p.dst_port && p.dst_port > 0) return '→'
  if (p.dst_port > p.src_port && p.src_port > 0) return '←'
  return '→'
}

// ════════════════════════════════════════
// 列排序
// ════════════════════════════════════════
type SortField = 'id' | 'timestamp' | 'src' | 'dst' | 'protocol' | 'length' | 'info' | 'delta' | 'interface' | null
const sortField = ref<SortField>(null)
const sortAsc = ref(true)

function toggleSort(field: SortField) {
  if (sortField.value === field) {
    sortAsc.value = !sortAsc.value
  } else {
    sortField.value = field
    sortAsc.value = true
  }
}

// ════════════════════════════════════════
// 过滤 + 排序后的列表
// ════════════════════════════════════════
const filtered = computed(() => {
  let result: Packet[]
  if (!props.filterText) {
    result = props.packets
  } else {
    result = props.packets.filter(p => matchesFilter(p, props.filterText))
  }
  if (sortField.value) {
    const field = sortField.value
    const asc = sortAsc.value
    result = [...result].sort((a, b) => {
      let cmp = 0
      switch (field) {
        case 'id': cmp = a.id - b.id; break
        case 'timestamp': cmp = a.timestamp.localeCompare(b.timestamp); break
        case 'src': cmp = (a.src + ':' + a.src_port).localeCompare(b.src + ':' + b.src_port); break
        case 'dst': cmp = (a.dst + ':' + a.dst_port).localeCompare(b.dst + ':' + b.dst_port); break
        case 'protocol': cmp = a.protocol.localeCompare(b.protocol); break
        case 'length': cmp = a.length - b.length; break
        case 'info': cmp = (a.payload_preview || a.info).localeCompare(b.payload_preview || b.info); break
        case 'interface': cmp = (a.interface || '').localeCompare(b.interface || ''); break
      }
      return asc ? cmp : -cmp
    })
  }
  return result
})
const matchedCount = computed(() => filtered.value.length)
const totalCount = computed(() => props.packets.length)

// ════════════════════════════════════════
// 虚拟滚动
// ════════════════════════════════════════
const ROW_HEIGHT = 26
const BUFFER = 10
const scrollContainer = ref<HTMLElement | null>(null)
const scrollTop = ref(0)
const viewportHeight = ref(600)

const visibleStart = computed(() => Math.max(0, Math.floor(scrollTop.value / ROW_HEIGHT) - BUFFER))
const visibleCount = computed(() => {
  const count = Math.ceil(viewportHeight.value / ROW_HEIGHT) + BUFFER * 2
  return Math.min(count, filtered.value.length)
})
const visibleEnd = computed(() => Math.min(filtered.value.length, visibleStart.value + visibleCount.value))
const visiblePackets = computed(() => filtered.value.slice(visibleStart.value, visibleEnd.value))
const totalScrollHeight = computed(() => filtered.value.length * ROW_HEIGHT)
const offsetY = computed(() => visibleStart.value * ROW_HEIGHT)

function onScroll() {
  if (scrollContainer.value) {
    scrollTop.value = scrollContainer.value.scrollTop
  }
}

function updateViewport() {
  if (scrollContainer.value) {
    viewportHeight.value = scrollContainer.value.clientHeight
  }
}

watch(() => props.packets.length, () => {
  if (scrollContainer.value) {
    scrollContainer.value.scrollTop = 0
    scrollTop.value = 0
  }
})

let resizeObserver: ResizeObserver | null = null
onMounted(async () => {
  try {
    const ids = await invoke<number[]>('get_marked')
    markedIds.value = new Set(ids)
  } catch (_) {}
  updateViewport()
  if (scrollContainer.value) {
    resizeObserver = new ResizeObserver(() => updateViewport())
    resizeObserver.observe(scrollContainer.value)
  }
  window.addEventListener('clear-marks', onClearMarks)
})

onUnmounted(() => {
  resizeObserver?.disconnect()
  window.removeEventListener('clear-marks', onClearMarks)
})

function onClearMarks() {
  markedIds.value = new Set()
}

// ── 标记 ──
const markedIds = ref<Set<number>>(new Set())
async function toggleMark(pkt: Packet) {
  try {
    const isMarked = await invoke<boolean>('toggle_mark', { packetId: pkt.id })
    if (isMarked) markedIds.value.add(pkt.id)
    else markedIds.value.delete(pkt.id)
  } catch (_) {}
}
function isMarked(pkt: Packet): boolean { return markedIds.value.has(pkt.id) }

// ── 右键菜单 ──
const contextPkt = ref<Packet | null>(null)
const contextX = ref(0)
const contextY = ref(0)
const showContext = ref(false)

function onRowContextMenu(e: MouseEvent, pkt: Packet) {
  e.preventDefault()
  contextPkt.value = pkt
  contextX.value = e.clientX
  contextY.value = e.clientY
  showContext.value = true
}
function closeContext() { showContext.value = false }

function applyFilter(field: string, value: string) {
  emit('update:filterText', `${field}:${value}`)
  closeContext()
}
function followStream(pkt: Packet) {
  emit('followStream', pkt)
  closeContext()
}
function copyToClipboard(text: string) {
  navigator.clipboard.writeText(text)
  closeContext()
}

// 网卡名缩写
function shortIface(name: string): string {
  if (name.length <= 12) return name
  return name.slice(0, 10) + '…'
}

// ── 协议徽章 ──
function pc(proto: string): string {
  const m: Record<string,string> = { HTTP:'proto-HTTP', TCP:'proto-TCP', TLS:'proto-TLS', DNS:'proto-DNS', QUIC:'proto-QUIC', ICMP:'proto-ICMP', ARP:'proto-ARP', IPv6:'proto-IPv6' }
  return m[proto.toUpperCase()] || 'proto-UNKNOWN'
}

const presets = [
  { label: 'HTTP', filter: 'http', color: 'var(--green)' },
  { label: 'TLS', filter: 'tls', color: 'var(--blue)' },
  { label: 'DNS', filter: 'dns', color: 'var(--pink)' },
  { label: 'TCP', filter: 'tcp', color: 'var(--orange)' },
  { label: '错误', filter: 'error|fail|500|4', color: 'var(--red)' },
  { label: '重传', filter: 'retransmission|retr', color: 'var(--red)' },
]
function applyPreset(f: string) { if (props.filterText === f) { emit('update:filterText', ''); return } emit('update:filterText', f) }

const analysisPresets = [
  { label: '安全审计', desc: '检测异常连接、可疑 IP、明文密码' },
  { label: '性能诊断', desc: '分析重传、延迟、吞吐量瓶颈' },
  { label: '合规检查', desc: '检查是否加密、敏感数据传输' },
]
const showAnalysisMenu = ref(false)
function runAnalysisPreset(preset: string) {
  showAnalysisMenu.value = false
  emit('update:filterText', '')
  emit('runAnalysis', preset)
}

function sortIcon(field: string): string {
  if (sortField.value !== field) return ''
  return sortAsc.value ? ' ↑' : ' ↓'
}

// ════════════════════════════════════════
// 查找数据包对话框 (Ctrl+K)
// ════════════════════════════════════════
const showFindDialog = ref(false)
const findQuery = ref('')
const findResults = computed(() => {
  const q = findQuery.value.trim().toLowerCase()
  if (!q) return []
  return props.packets.filter(p =>
    p.src.toLowerCase().includes(q) || p.dst.toLowerCase().includes(q) ||
    p.protocol.toLowerCase().includes(q) || p.info.toLowerCase().includes(q) ||
    p.payload_preview.toLowerCase().includes(q)
  ).slice(0, 50)
})

function jumpToPacket(pkt: Packet) {
  emit('update:filterText', '')
  nextTick(() => {
    const idx = filtered.value.findIndex(p => p.id === pkt.id)
    if (idx >= 0 && scrollContainer.value) {
      scrollContainer.value.scrollTop = Math.max(0, idx * ROW_HEIGHT - viewportHeight.value / 2)
    }
  })
  showFindDialog.value = false
}

function closeFindDialog() { showFindDialog.value = false }

function onFindKeydown(e: KeyboardEvent) {
  if (e.key === 'Escape') { showFindDialog.value = false }
}

const onFindPacket = () => { showFindDialog.value = true; findQuery.value = '' }
onMounted(() => window.addEventListener('find-packet', onFindPacket))
onUnmounted(() => window.removeEventListener('find-packet', onFindPacket))
</script>

<template>
  <div class="packet-panel" @click="closeContext">
    <div class="packet-toolbar">
      <input :value="filterText" @input="emit('update:filterText', ($event.target as HTMLInputElement).value)" placeholder='过滤: src:192.168 and port:80 | tcp.port==443 | not dns | http or tls' />
      <div class="chip-group">
        <button v-for="p in presets" :key="p.filter" class="chip" :class="{ active: filterText === p.filter }" @click="applyPreset(p.filter)" :style="{ '--chip-color': p.color }">{{ p.label }}</button>
      </div>
      <div class="preset-dropdown" @click.stop>
        <button class="chip preset-trigger" :class="{ active: showAnalysisMenu }" :disabled="!packets.length || isAnalyzing" @click="showAnalysisMenu = !showAnalysisMenu">⚡ 一键分析</button>
        <div class="preset-menu" v-if="showAnalysisMenu" @click.stop>
          <div v-for="p in analysisPresets" :key="p.label" class="preset-item" :class="{ disabled: !packets.length || isAnalyzing }" @click="runAnalysisPreset(p.label)">
            <div class="preset-name">{{ p.label }}</div>
            <div class="preset-desc">{{ p.desc }}</div>
          </div>
        </div>
      </div>
      <button class="chip find-btn" @click="showFindDialog = true" title="Ctrl+K">🔍</button>
      <span class="count-badge">{{ filtered.length }} / {{ packets.length }}</span>
    </div>
    <div class="packet-stats"><span>总包数 <strong>{{ stats.total }}</strong></span><span v-for="[p,c] in stats.protocols" :key="p">{{ p }} <strong>{{ c }}</strong></span></div>
    <div class="packet-header">
      <span class="num sort-col" @click="toggleSort('id')">#{{ sortIcon('id') }}</span>
      <span class="ts sort-col" @click="toggleSort('timestamp')">时间{{ sortIcon('timestamp') }}</span>
      <span class="dir-col">方向</span>
      <span class="sort-col iface-col" @click="toggleSort('interface')">网卡{{ sortIcon('interface') }}</span>
      <span class="sort-col" @click="toggleSort('src')">源地址{{ sortIcon('src') }}</span>
      <span class="sort-col" @click="toggleSort('dst')">目标地址{{ sortIcon('dst') }}</span>
      <span class="sort-col" @click="toggleSort('protocol')">协议{{ sortIcon('protocol') }}</span>
      <span class="sort-col len" @click="toggleSort('length')">长度{{ sortIcon('length') }}</span>
      <span class="delta-col">Δ时间</span>
      <span class="sort-col" @click="toggleSort('info')">信息{{ sortIcon('info') }}</span>
    </div>
    <div class="packet-list" ref="scrollContainer" @scroll="onScroll" @contextmenu.prevent="closeContext">
      <div class="virtual-spacer" :style="{ height: totalScrollHeight + 'px', position: 'relative' }">
        <div class="virtual-viewport" :style="{ transform: `translateY(${offsetY}px)` }">
          <div v-for="pkt in visiblePackets" :key="pkt.id"
            class="packet-row" :class="{ 'is-marked': isMarked(pkt), 'expert-error': getExpertLevel(pkt)==='error', 'expert-warning': getExpertLevel(pkt)==='warning', 'expert-note': getExpertLevel(pkt)==='note' }"
            @click="emit('selectPacket', pkt)"
            @contextmenu="onRowContextMenu($event, pkt)"
            :title="`${pkt.src}${pkt.src_port ? ':' + pkt.src_port : ''} → ${pkt.dst}${pkt.dst_port ? ':' + pkt.dst_port : ''} | ${pkt.protocol} | ${pkt.payload_preview || pkt.info || ''}`">
            <span class="num">{{ pkt.id }}</span>
            <span class="ts">{{ pkt.timestamp }}</span>
            <span class="dir-col dir-badge" :class="getDirection(pkt)==='→' ? 'dir-out' : 'dir-in'">{{ getDirection(pkt) }}</span>
            <span class="iface-badge" v-if="pkt.interface" :title="pkt.interface">{{ shortIface(pkt.interface) }}</span>
            <span class="iface-badge" v-else style="opacity:0.3">—</span>
            <span style="color:var(--text-secondary)">{{ pkt.src }}{{ pkt.src_port ? ':' + pkt.src_port : '' }}</span>
            <span style="color:var(--text-secondary)">{{ pkt.dst }}{{ pkt.dst_port ? ':' + pkt.dst_port : '' }}</span>
            <span class="proto-cell"><span class="proto-badge" :class="pc(pkt.protocol)">{{ pkt.protocol }}</span></span>
            <span class="len-cell">{{ pkt.length }}</span>
            <span class="delta-col delta-text">{{ deltaMap.get(pkt.id) || '' }}</span>
            <span class="info">{{ pkt.payload_preview || pkt.info.slice(0,80) }}</span>
            <span v-if="isMarked(pkt)" class="mark-indicator">●</span>
          </div>
        </div>
      </div>
      <div v-if="filtered.length === 0" style="padding:28px;text-align:center;color:var(--text-dim);font-size:11px">{{ packets.length === 0 ? '点击「抓包」「导入」，或顶部「◈ 示例」' : '无匹配' }}</div>
    </div>
    <Teleport to="body">
      <div v-if="showContext && contextPkt" class="context-menu" :style="{ left: contextX + 'px', top: contextY + 'px' }" @click.stop>
        <div class="ctx-item" @click="followStream(contextPkt!)">▶ Follow TCP Stream</div>
        <div class="ctx-divider"></div>
        <div class="ctx-item" @click="applyFilter('src', contextPkt!.src)">过滤: src == {{ contextPkt!.src }}</div>
        <div class="ctx-item" @click="applyFilter('dst', contextPkt!.dst)">过滤: dst == {{ contextPkt!.dst }}</div>
        <div class="ctx-item" v-if="contextPkt!.src_port" @click="applyFilter('port', contextPkt!.src_port.toString())">过滤: port == {{ contextPkt!.src_port }}</div>
        <div class="ctx-item" v-if="contextPkt!.dst_port" @click="applyFilter('port', contextPkt!.dst_port.toString())">过滤: port == {{ contextPkt!.dst_port }}</div>
        <div class="ctx-item" @click="applyFilter('proto', contextPkt!.protocol.toLowerCase())">过滤: proto == {{ contextPkt!.protocol }}</div>
        <div class="ctx-divider"></div>
        <div class="ctx-item" @click="toggleMark(contextPkt!)">{{ isMarked(contextPkt!) ? '取消标记' : '标记数据包' }}</div>
        <div class="ctx-item" @click="copyToClipboard(contextPkt!.src + ':' + contextPkt!.src_port + ' → ' + contextPkt!.dst + ':' + contextPkt!.dst_port)">复制连接信息</div>
      </div>
    </Teleport>

    <!-- 查找数据包对话框 -->
    <Teleport to="body">
      <div v-if="showFindDialog" class="find-overlay" @click.self="closeFindDialog" @keydown="onFindKeydown">
        <div class="find-window">
          <div class="find-header">
            <span>🔍 查找数据包</span>
            <span class="find-close" @click="closeFindDialog">✕</span>
          </div>
          <div class="find-body">
            <input v-model="findQuery" placeholder="搜索 IP、端口、协议、URL、关键字..." class="find-input" autofocus @keydown.esc="closeFindDialog" />
            <div class="find-hint" v-if="findQuery.trim()">{{ findResults.length }} 个匹配（最多显示 50）</div>
            <div class="find-results" v-if="findResults.length > 0">
              <div v-for="r in findResults" :key="r.id" class="find-item" @click="jumpToPacket(r)">
                <span class="find-item-id">#{{ r.id }}</span>
                <span class="find-item-ts">{{ r.timestamp }}</span>
                <span class="find-item-proto">{{ r.protocol }}</span>
                <span class="find-item-detail">{{ r.src }}:{{ r.src_port }} → {{ r.dst }}:{{ r.dst_port }}</span>
              </div>
            </div>
            <div class="find-empty" v-else-if="findQuery.trim()">无匹配结果</div>
          </div>
        </div>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.packet-panel { flex: 1; display: flex; flex-direction: column; min-width: 0; min-height: 0; }
.packet-toolbar { display: flex; gap: 4px; padding: 6px 12px; align-items: center; border-bottom: 1px solid var(--border); }
.packet-toolbar input { flex: 1; padding: 5px 10px; height: 30px; background: var(--bg-surface); border: 1px solid var(--border); border-radius: 5px; color: var(--text); font-size: 13px; outline: none; font-family: inherit; }
.packet-toolbar input:focus { border-color: var(--accent); }
.packet-toolbar input::placeholder { color: var(--text-dim); }
.chip-group { display: flex; gap: 2px; }
.chip { border: none; background: var(--bg); color: var(--chip-color, var(--text-secondary)); font-size: 10px; font-weight: 600; padding: 2px 8px; height: 24px; border-radius: 4px; cursor: pointer; border: 1px solid var(--border-light); font-family: inherit; transition: .1s; }
.chip:hover { background: color-mix(in srgb, var(--chip-color, var(--text)) 10%, transparent); }
.chip.active { background: var(--chip-color, var(--accent)); color: #fff; border-color: transparent; }
.count-badge { font-size: 9px; color: var(--text-dim); font-family: 'SF Mono',monospace; white-space: nowrap; }
.find-btn { font-size: 10px; cursor: pointer; }
.preset-dropdown { position: relative; }
.preset-trigger { background: linear-gradient(135deg, var(--accent-bg), transparent); border-color: var(--accent-border) !important; color: var(--accent) !important; font-weight: 600; }
.preset-trigger.active { background: var(--accent-bg); }
.preset-menu { position: absolute; top: 100%; right: 0; margin-top: 4px; width: 220px; background: var(--bg-surface); border: 1px solid var(--border); border-radius: 6px; box-shadow: var(--shadow-lg); z-index: 100; overflow: hidden; }
.preset-item { padding: 8px 10px; cursor: pointer; transition: background .1s; border-bottom: 1px solid var(--border-light); }
.preset-item:last-child { border-bottom: none; }
.preset-item:hover { background: var(--bg-hover); }
.preset-item.disabled { opacity: 0.4; cursor: not-allowed; }
.preset-item.disabled:hover { background: transparent; }
.preset-name { font-size: 11px; font-weight: 600; color: var(--text); }
.preset-desc { font-size: 9px; color: var(--text-dim); margin-top: 1px; }
.packet-stats { display: flex; gap: 10px; padding: 3px 12px; font-size: 9px; color: var(--text-dim); border-bottom: 1px solid var(--border-light); background: color-mix(in srgb, var(--text) 1%, transparent); }
.packet-stats strong { color: var(--text-secondary); font-weight: 600; }
.packet-header {
  display: grid; grid-template-columns: 22px 75px 20px 55px 1fr 1fr 42px 40px 42px 1fr;
  gap: 8px; padding: 4px 12px; align-items: center;
  font-size: 9px; font-weight: 600; color: var(--text-dim);
  border-bottom: 1px solid var(--border-light); letter-spacing: 0.2px; text-transform: uppercase;
}
.packet-header .sort-col { cursor: pointer; user-select: none; }
.packet-header .sort-col:hover { color: var(--text-secondary); }
.packet-header .num { text-align: right; }
.packet-header .len { text-align: right; }
.packet-header .delta-col { text-align: right; }
.packet-header .dir-col { text-align: center; }
.packet-header .iface-col { text-align: center; }
.packet-list { flex: 1; overflow-y: auto; position: relative; }
.virtual-spacer { width: 100%; }
.virtual-viewport { position: absolute; top: 0; left: 0; width: 100%; }
.packet-row {
  display: grid; grid-template-columns: 22px 75px 20px 55px 1fr 1fr 42px 40px 42px 1fr;
  gap: 8px; padding: 3px 12px; border-bottom: 1px solid rgba(255,255,255,0.015);
  cursor: pointer; align-items: center; height: 26px; transition: background .08s; position: relative;
}
.packet-row:nth-child(even) { background: color-mix(in srgb, var(--text) 2%, transparent); }
.packet-row:hover { background: color-mix(in srgb, var(--accent) 8%, transparent); }
.packet-row.is-marked { background: color-mix(in srgb, var(--orange) 12%, transparent) !important; border-left: 2px solid var(--orange); }
.packet-row.expert-error { background: color-mix(in srgb, var(--red) 10%, transparent) !important; border-left: 2px solid var(--red); }
.packet-row.expert-warning { background: color-mix(in srgb, var(--orange) 8%, transparent) !important; border-left: 2px solid var(--orange); }
.packet-row.expert-note { border-left: 2px solid var(--blue); }
.packet-row .num { color: var(--text-dim); text-align: right; font-size: 10px; font-family: 'SF Mono', 'Cascadia Code', monospace; }
.packet-row > * { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.packet-row .ts { font-size: 11px; color: var(--text-secondary); font-family: 'SF Mono', 'Cascadia Code', monospace; }
.packet-row .dir-col { text-align: center; font-weight: 700; font-size: 10px; }
.dir-badge.dir-out { color: var(--green); }
.dir-badge.dir-in { color: var(--blue); }
.packet-row .delta-col { text-align: right; font-size: 9px; color: var(--text-dim); font-family: 'SF Mono', 'Cascadia Code', monospace; }
.packet-row .iface-badge { font-size: 8px; padding: 1px 5px; border-radius: 3px; background: color-mix(in srgb, var(--accent) 15%, transparent); color: var(--accent); text-align: center; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; cursor: default; }
.packet-row .info { color: var(--text-secondary); font-size: 11px; }
.proto-cell { display: flex; align-items: center; }
.len-cell { text-align: right; color: var(--text-dim); }
.proto-badge { display: inline-flex; align-items: center; justify-content: center; padding: 0 5px; height: 18px; border-radius: 3px; font-size: 9px; font-weight: 700; letter-spacing: 0.1px; }
.proto-HTTP { color: var(--green); background: var(--green-bg); }
.proto-TCP  { color: var(--orange); background: var(--orange-bg); }
.proto-TLS  { color: var(--blue); background: var(--blue-bg); }
.proto-DNS  { color: var(--pink); background: var(--pink-bg); }
.proto-QUIC { color: var(--purple); background: var(--purple-bg); }
.proto-ICMP { color: var(--cyan); background: var(--cyan-bg); }
.proto-ARP  { color: var(--orange); background: var(--orange-bg); }
.proto-IPv6 { color: var(--text-dim); background: var(--bg-elevated); }
.proto-UNKNOWN { color: var(--text-dim); background: var(--border-light); }
.mark-indicator { position: absolute; right: 6px; top: 2px; font-size: 8px; color: var(--orange); }
.context-menu { position: fixed; z-index: 9999; min-width: 200px; background: var(--bg-surface); border: 1px solid var(--border); border-radius: 6px; box-shadow: 0 4px 20px rgba(0,0,0,0.3); padding: 4px 0; }
.ctx-item { padding: 6px 12px; font-size: 11px; color: var(--text); cursor: pointer; transition: background .1s; }
.ctx-item:hover { background: var(--accent); color: #fff; }
.ctx-divider { height: 1px; background: var(--border-light); margin: 2px 8px; }

/* 查找对话框 */
.find-overlay { position: fixed; inset: 0; z-index: 4000; background: rgba(0,0,0,0.45); display: flex; align-items: flex-start; justify-content: center; padding-top: 80px; }
.find-window { width: 520px; max-width: 90vw; max-height: 480px; display: flex; flex-direction: column; background: var(--bg-surface); border: 1px solid var(--border); border-radius: 8px; box-shadow: 0 8px 32px rgba(0,0,0,0.35); overflow: hidden; }
.find-header { display: flex; justify-content: space-between; align-items: center; padding: 10px 14px; border-bottom: 1px solid var(--border); font-size: 13px; font-weight: 600; color: var(--text); }
.find-close { cursor: pointer; color: var(--text-dim); font-size: 14px; width: 22px; height: 22px; display: flex; align-items: center; justify-content: center; border-radius: 4px; }
.find-close:hover { background: var(--bg-hover); color: var(--text); }
.find-body { padding: 10px 14px; display: flex; flex-direction: column; gap: 6px; overflow-y: auto; }
.find-input { padding: 7px 10px; height: 34px; background: var(--bg); border: 1px solid var(--border); border-radius: 5px; color: var(--text); font-size: 13px; outline: none; font-family: inherit; }
.find-input:focus { border-color: var(--accent); }
.find-hint { font-size: 10px; color: var(--text-dim); }
.find-results { display: flex; flex-direction: column; gap: 2px; max-height: 360px; overflow-y: auto; }
.find-item { display: flex; gap: 6px; padding: 5px 8px; border-radius: 4px; cursor: pointer; font-size: 11px; align-items: center; transition: background .1s; }
.find-item:hover { background: var(--bg-hover); }
.find-item-id { color: var(--text-dim); font-family: 'SF Mono',monospace; width: 36px; flex-shrink: 0; }
.find-item-ts { color: var(--text-dim); font-family: 'SF Mono',monospace; width: 60px; flex-shrink: 0; }
.find-item-proto { color: var(--accent); font-weight: 600; width: 40px; flex-shrink: 0; }
.find-item-detail { color: var(--text-secondary); font-family: 'SF Mono',monospace; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.find-empty { font-size: 11px; color: var(--text-dim); padding: 12px; text-align: center; }
</style>

<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import type { Packet } from '../types'
const props = defineProps<{ packet: Packet }>()
const emit = defineEmits<{ close: [] }>()

// ── 拖拽 ──
const posX = ref(0); const posY = ref(0); const isDragging = ref(false)
let dragStartX = 0, dragStartY = 0, originX = 0, originY = 0
function onHeaderMouseDown(e: MouseEvent) {
  if ((e.target as HTMLElement).closest('.close, .resize-handle')) return
  isDragging.value = true; dragStartX = e.clientX; dragStartY = e.clientY
  originX = posX.value; originY = posY.value; e.preventDefault()
}
function onMouseMove(e: MouseEvent) { if (isDragging.value) { posX.value = originX + (e.clientX - dragStartX); posY.value = originY + (e.clientY - dragStartY) } }
function onMouseUp() { isDragging.value = false }
onMounted(() => { window.addEventListener('mousemove', onMouseMove); window.addEventListener('mouseup', onMouseUp) })
onUnmounted(() => { window.removeEventListener('mousemove', onMouseMove); window.removeEventListener('mouseup', onMouseUp) })

// ── 缩放 ──
const panelWidth = ref(820); const panelHeight = ref(520); const isResizing = ref(false)
let resizeStartX = 0, resizeStartY = 0, resizeOriginW = 0, resizeOriginH = 0
function onResizeMouseDown(e: MouseEvent) {
  isResizing.value = true; resizeStartX = e.clientX; resizeStartY = e.clientY
  resizeOriginW = panelWidth.value; resizeOriginH = panelHeight.value; e.preventDefault(); e.stopPropagation()
}
function onResizeMove(e: MouseEvent) { if (isResizing.value) { panelWidth.value = Math.max(500, resizeOriginW + (e.clientX - resizeStartX)); panelHeight.value = Math.max(300, resizeOriginH + (e.clientY - resizeStartY)) } }
function onResizeUp() { isResizing.value = false }
onMounted(() => { window.addEventListener('mousemove', onResizeMove); window.addEventListener('mouseup', onResizeUp) })
onUnmounted(() => { window.removeEventListener('mousemove', onResizeMove); window.removeEventListener('mouseup', onResizeUp) })

// ── 原始字节 / Hex Dump ──
// 实时/导入包推送到前端时会清空 raw_bytes，因此详情面板按包 ID 向后端拉取，
// 既恢复协议树，也避免把每个完整帧都塞进前端列表。
const rawBytes = ref<number[]>(props.packet.raw_bytes || [])
const hexDump = ref('')
const hexLoading = ref(true)
onMounted(async () => {
  try {
    const raw = await invoke<number[]>('get_packet_raw', { packetId: props.packet.id })
    if (raw.length) rawBytes.value = raw
  } catch (_) {
    rawBytes.value = props.packet.raw_bytes || []
  }
  try { hexDump.value = await invoke<string>('get_packet_hex', { packetId: props.packet.id }) }
  catch (_) { hexDump.value = '' }
  hexLoading.value = false
})

// ── 协议解析树 ──
interface TreeNode { label: string; value?: string; children?: TreeNode[]; expanded?: boolean }

const protoTree = computed<TreeNode[]>(() => {
  const raw = rawBytes.value
  const tree: TreeNode[] = []
  if (!raw || raw.length < 14) return tree

  // Frame
  tree.push({ label: 'Frame', value: `${raw.length} bytes on wire`, expanded: true, children: [
    { label: 'Arrival Time', value: props.packet.timestamp },
    { label: 'Epoch Time', value: `${props.packet.ts_epoch_micros} μs` },
    { label: 'Frame Length', value: `${raw.length} bytes` },
    { label: 'Capture Length', value: `${raw.length} bytes` },
  ]})

  // Ethernet
  const ethType = (raw[12] << 8) | raw[13]
  const dstMac = fmtMac(raw, 0)
  const srcMac = fmtMac(raw, 6)
  const ethChildren: TreeNode[] = [
    { label: 'Destination', value: dstMac },
    { label: 'Source', value: srcMac },
    { label: 'Type', value: `0x${ethType.toString(16).toUpperCase().padStart(4, '0')}` },
  ]
  tree.push({ label: 'Ethernet II', value: `src: ${srcMac}`, expanded: false, children: ethChildren })

  let nextOffset = 14
  let nextProto = ethType

  // IPv4
  if (nextProto === 0x0800 && raw.length >= nextOffset + 20) {
    const b = nextOffset
    const ihl = (raw[b] & 0x0f) * 4
    const totalLen = readU16(raw, b + 2)
    const ident = readU16(raw, b + 4)
    const flagsFrag = readU16(raw, b + 6)
    const flags = (flagsFrag >> 13) & 0x07
    const fragOff = flagsFrag & 0x1fff
    const ttl = raw[b + 8]
    const protoNum = raw[b + 9]
    const checksum = readU16(raw, b + 10)
    const srcIp = `${raw[b+12]}.${raw[b+13]}.${raw[b+14]}.${raw[b+15]}`
    const dstIp = `${raw[b+16]}.${raw[b+17]}.${raw[b+18]}.${raw[b+19]}`
    const flagsStr = (flags & 0x02 ? 'DF ' : '') + (flags & 0x01 ? 'MF ' : '')
    tree.push({ label: 'Internet Protocol Version 4', value: `${srcIp} → ${dstIp}`, expanded: false, children: [
      { label: 'Version', value: '4' },
      { label: 'Header Length', value: `${ihl} bytes (${ihl/4} × 32-bit)` },
      { label: 'DSCP / ECN', value: `0x${raw[b+1].toString(16).padStart(2,'0')}` },
      { label: 'Total Length', value: `${totalLen} bytes` },
      { label: 'Identification', value: `0x${ident.toString(16).padStart(4,'0')} (${ident})` },
      { label: 'Flags', value: flagsStr || 'None' },
      { label: 'Fragment Offset', value: `${fragOff}` },
      { label: 'Time to Live', value: `${ttl}` },
      { label: 'Protocol', value: protoName(protoNum) },
      { label: 'Header Checksum', value: `0x${checksum.toString(16).padStart(4,'0')}` },
      { label: 'Source Address', value: srcIp },
      { label: 'Destination Address', value: dstIp },
    ]})
    nextOffset = b + ihl
    nextProto = protoNum
  }

  // IPv6
  if (nextProto === 0x86DD && raw.length >= nextOffset + 40) {
    const b = nextOffset
    const ver = (raw[b] >> 4) & 0x0f
    const tclass = ((raw[b] & 0x0f) << 4) | ((raw[b+1] >> 4) & 0x0f)
    const payloadLen = readU16(raw, b + 4)
    const nextHdr = raw[b + 6]
    const hopLimit = raw[b + 7]
    const srcIp = fmtIPv6(raw, b + 8)
    const dstIp = fmtIPv6(raw, b + 24)
    tree.push({ label: 'Internet Protocol Version 6', value: `${srcIp} → ${dstIp}`, expanded: false, children: [
      { label: 'Version', value: `${ver}` },
      { label: 'Traffic Class', value: `0x${tclass.toString(16).padStart(2,'0')}` },
      { label: 'Payload Length', value: `${payloadLen}` },
      { label: 'Next Header', value: protoName(nextHdr) },
      { label: 'Hop Limit', value: `${hopLimit}` },
      { label: 'Source Address', value: srcIp },
      { label: 'Destination Address', value: dstIp },
    ]})
    nextOffset = b + 40
    nextProto = nextHdr
  }

  // TCP
  if (nextProto === 6 && raw.length >= nextOffset + 20) {
    const b = nextOffset
    const srcPort = readU16(raw, b)
    const dstPort = readU16(raw, b + 2)
    const seqNum = readU32(raw, b + 4)
    const ackNum = readU32(raw, b + 8)
    const dataOffset = ((raw[b + 12] >> 4) & 0x0f) * 4
    const flagsByte = raw[b + 13]
    const window = readU16(raw, b + 14)
    const checksum = readU16(raw, b + 16)
    const urgPtr = readU16(raw, b + 18)
    const flagsList: string[] = []
    if (flagsByte & 0x02) flagsList.push('SYN')
    if (flagsByte & 0x10) flagsList.push('ACK')
    if (flagsByte & 0x01) flagsList.push('FIN')
    if (flagsByte & 0x04) flagsList.push('RST')
    if (flagsByte & 0x08) flagsList.push('PSH')
    if (flagsByte & 0x20) flagsList.push('URG')
    const payloadLen = raw.length - b - dataOffset
    tree.push({ label: 'Transmission Control Protocol', value: `:${srcPort} → :${dstPort} [${flagsList.join(', ')}]`, expanded: false, children: [
      { label: 'Source Port', value: `${srcPort}` },
      { label: 'Destination Port', value: `${dstPort}` },
      { label: 'Sequence Number', value: `${seqNum}` },
      { label: 'Acknowledgment Number', value: `${ackNum}` },
      { label: 'Header Length', value: `${dataOffset} bytes` },
      { label: 'Flags', value: `0x${flagsByte.toString(16).padStart(2,'0')} (${flagsList.join(', ')})` },
      { label: 'Window', value: `${window}` },
      { label: 'Checksum', value: `0x${checksum.toString(16).padStart(4,'0')}` },
      { label: 'Urgent Pointer', value: `${urgPtr}` },
      { label: 'Payload Length', value: `${Math.max(0, payloadLen)} bytes` },
    ]})
    nextOffset = b + dataOffset
  }

  // UDP
  if (nextProto === 17 && raw.length >= nextOffset + 8) {
    const b = nextOffset
    const srcPort = readU16(raw, b)
    const dstPort = readU16(raw, b + 2)
    const udpLen = readU16(raw, b + 4)
    const checksum = readU16(raw, b + 6)
    tree.push({ label: 'User Datagram Protocol', value: `:${srcPort} → :${dstPort}`, expanded: false, children: [
      { label: 'Source Port', value: `${srcPort}` },
      { label: 'Destination Port', value: `${dstPort}` },
      { label: 'Length', value: `${udpLen} bytes` },
      { label: 'Checksum', value: `0x${checksum.toString(16).padStart(4,'0')}` },
    ]})
    nextOffset = b + 8
  }

  // Application data
  if (nextOffset < raw.length) {
    const appLen = raw.length - nextOffset
    if (appLen > 0) {
      const preview = props.packet.payload_preview || props.packet.info
      tree.push({ label: 'Application Data', value: `${appLen} bytes`, expanded: false, children: [
        { label: 'Protocol', value: props.packet.protocol },
        { label: 'Preview', value: preview.slice(0, 120) || '(empty)' },
      ]})
    }
  }

  return tree
})

function readU16(raw: number[] | Uint8Array, offset: number): number {
  return (raw[offset] << 8) | raw[offset + 1]
}
function readU32(raw: number[] | Uint8Array, offset: number): number {
  return ((raw[offset] << 24) | (raw[offset+1] << 16) | (raw[offset+2] << 8) | raw[offset+3]) >>> 0
}
function fmtMac(raw: number[] | Uint8Array, offset: number): string {
  return Array.from(raw.slice(offset, offset + 6)).map(b => b.toString(16).padStart(2, '0')).join(':')
}
function fmtIPv6(raw: number[] | Uint8Array, offset: number): string {
  return Array.from({ length: 8 }, (_, i) => readU16(raw, offset + i * 2).toString(16)).join(':')
}
function protoName(num: number): string {
  const names: Record<number, string> = { 1: 'ICMP', 2: 'IGMP', 6: 'TCP', 17: 'UDP', 41: 'IPv6', 47: 'GRE', 50: 'ESP', 58: 'ICMPv6', 89: 'OSPF', 132: 'SCTP' }
  return names[num] || `${num}`
}

const expandedNodes = ref<Set<string>>(new Set(['Frame']))
function toggleNode(label: string) {
  if (expandedNodes.value.has(label)) { expandedNodes.value.delete(label) }
  else { expandedNodes.value.add(label) }
}
</script>

<template>
  <div class="detail-overlay" @click.self="emit('close')">
    <div class="detail-window" :style="{ width: panelWidth+'px', height: panelHeight+'px', transform: `translate(calc(-50% + ${posX}px), calc(-50% + ${posY}px))`, cursor: isDragging ? 'grabbing' : 'default' }">
      <div class="detail-header" @mousedown="onHeaderMouseDown" :style="{ cursor: isDragging ? 'grabbing' : 'grab' }">
        <span class="title">#{{ packet.id }} · {{ packet.protocol }} · {{ packet.src }} → {{ packet.dst }}</span>
        <span class="close" @click="emit('close')">✕</span>
      </div>
      <div class="detail-body">
        <div class="detail-left">
          <div class="tree-section">
            <div v-if="protoTree.length === 0" class="tree-empty">暂无原始字节，无法生成协议树</div>
            <template v-for="node in protoTree" :key="node.label">
              <div class="tree-layer" @click="toggleNode(node.label)">
                <span class="arrow" :class="{ open: expandedNodes.has(node.label) }">▶</span>
                <span class="key">{{ node.label }}</span>
                <span class="val">{{ node.value }}</span>
              </div>
              <template v-if="expandedNodes.has(node.label) && node.children">
                <div class="tree-field" v-for="child in node.children" :key="child.label">
                  <span class="field-key">{{ child.label }}</span>
                  <span class="field-val">{{ child.value }}</span>
                </div>
              </template>
            </template>
          </div>
        </div>
        <div class="detail-right">
          <div class="hex-header">Hex Dump</div>
          <pre class="hex-dump" v-if="hexLoading">Loading...</pre>
          <pre class="hex-dump" v-else-if="hexDump">{{ hexDump }}</pre>
          <div class="hex-empty" v-else>No raw bytes available</div>
        </div>
      </div>
      <div class="resize-handle" @mousedown="onResizeMouseDown"></div>
    </div>
  </div>
</template>

<style scoped>
.detail-overlay { position: fixed; inset: 0; z-index: 1000; background: rgba(0,0,0,0.4); display: flex; align-items: center; justify-content: center; }
.detail-window { position: absolute; top: 50%; left: 50%; display: flex; flex-direction: column; background: var(--bg-surface); border: 1px solid var(--border); border-radius: 8px; box-shadow: var(--shadow-lg); overflow: hidden; min-width: 500px; min-height: 300px; animation: fadeScale 150ms ease; }
@keyframes fadeScale { from { opacity: 0; transform: translate(calc(-50% + 0px), calc(-50% + 0px)) scale(0.95); } to { opacity: 1; transform: translate(calc(-50% + 0px), calc(-50% + 0px)) scale(1); } }
.detail-header { display: flex; justify-content: space-between; align-items: center; padding: 8px 12px; border-bottom: 1px solid var(--border); user-select: none; flex-shrink: 0; }
.detail-header .title { font-size: 13px; font-weight: 600; color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.detail-header .close { width: 22px; height: 22px; display: flex; align-items: center; justify-content: center; border-radius: 4px; cursor: pointer; font-size: 13px; color: var(--text-dim); flex-shrink: 0; }
.detail-header .close:hover { background: var(--bg-hover); color: var(--text); }
.detail-body { flex: 1; overflow-y: auto; display: flex; flex-direction: row; min-height: 0; }
.detail-left { flex: 1; padding: 10px 12px; display: flex; flex-direction: column; gap: 8px; overflow-y: auto; }
.detail-right { width: 340px; min-width: 340px; padding: 10px 12px; background: var(--bg); border-left: 1px solid var(--border-light); overflow-y: auto; }

/* 协议解析树 */
.tree-section { display: flex; flex-direction: column; }
.tree-empty { font-size: 11px; color: var(--text-dim); padding: 16px; text-align: center; }
.tree-layer { display: flex; align-items: center; gap: 6px; padding: 5px 8px; border-radius: 4px; font-size: 12px; cursor: pointer; border: 1px solid var(--border-light); background: var(--bg); margin-bottom: 2px; transition: background .1s; }
.tree-layer:hover { background: var(--bg-hover); border-color: var(--accent-border); }
.tree-layer .arrow { font-size: 8px; color: var(--text-dim); width: 12px; flex-shrink: 0; transition: transform .15s; display: inline-block; }
.tree-layer .arrow.open { transform: rotate(90deg); }
.tree-layer .key { color: var(--text); font-weight: 600; white-space: nowrap; flex-shrink: 0; }
.tree-layer .val { color: var(--text-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: 'SF Mono',monospace; font-size: 11px; }
.tree-field { display: flex; gap: 8px; padding: 2px 8px 2px 28px; font-size: 11px; border-bottom: 1px solid rgba(255,255,255,0.02); }
.tree-field .field-key { color: var(--text-dim); white-space: nowrap; min-width: 120px; flex-shrink: 0; }
.tree-field .field-val { color: var(--text-secondary); font-family: 'SF Mono',monospace; word-break: break-all; }
.tree-field:hover { background: color-mix(in srgb, var(--accent) 5%, transparent); }

.hex-header { font-size: 10px; font-weight: 600; letter-spacing: 0.2px; color: var(--text-dim); margin-bottom: 4px; }
.hex-dump { font-family: 'SF Mono','JetBrains Mono',monospace; font-size: 10.5px; line-height: 1.6; color: var(--text-secondary); white-space: pre; }
.hex-empty { font-size: 11px; color: var(--text-dim); padding: 20px; text-align: center; }
.resize-handle { position: absolute; bottom: 0; right: 0; width: 16px; height: 16px; cursor: nwse-resize; background: linear-gradient(135deg, transparent 50%, var(--text-muted) 50%); border-radius: 0 0 8px 0; opacity: 0.4; transition: opacity .15s; }
.resize-handle:hover { opacity: 0.8; }
</style>

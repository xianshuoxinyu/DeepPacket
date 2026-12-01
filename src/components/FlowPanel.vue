<script setup lang="ts">
import { ref, computed, onMounted, watch } from 'vue'
import { invoke } from '@tauri-apps/api/core'

const props = defineProps<{ refreshKey: number }>()

interface Flow {
  src: string; src_port: number; dst: string; dst_port: number
  packets: number; bytes: number
  start_ts: string; end_ts: string
  http_method: string | null; http_path: string | null
  http_status: number | null; tls_sni: string | null
  dns_query: string | null
}

interface FlowDetailPacket {
  id: number; timestamp: string
  src: string; src_port: number; dst: string; dst_port: number
  protocol: string; length: number
  info: string; payload_preview: string
  tcp_seq: number; tcp_ack: number; tcp_flags: number; tcp_payload_len: number
}

interface FlowDetail {
  packets: FlowDetailPacket[]
  reconstructed_text: string
}

const flows = ref<Flow[]>([])
const loading = ref(true)
const searchText = ref('')

// 过滤逻辑
const filteredFlows = computed(() => {
  const q = searchText.value.toLowerCase().trim()
  if (!q) return flows.value
  return flows.value.filter(f => {
    // 按 IP:端口 匹配
    if (`${f.src}:${f.src_port}`.toLowerCase().includes(q)) return true
    if (`${f.dst}:${f.dst_port}`.toLowerCase().includes(q)) return true
    // 按 IP 匹配
    if (f.src.toLowerCase().includes(q)) return true
    if (f.dst.toLowerCase().includes(q)) return true
    // 按端口匹配
    if (f.src_port.toString() === q || f.dst_port.toString() === q) return true
    // 按协议匹配
    if (f.http_method?.toLowerCase().includes(q)) return true
    if (f.http_path?.toLowerCase().includes(q)) return true
    if (f.tls_sni?.toLowerCase().includes(q)) return true
    if (f.dns_query?.toLowerCase().includes(q)) return true
    // 按 HTTP 状态码
    if (f.http_status?.toString() === q) return true
    return false
  })
})
const matchCount = computed(() => filteredFlows.value.length)

// 会话详情弹窗
const showDetail = ref(false)
const detailLoading = ref(false)
const detail = ref<FlowDetail | null>(null)
const detailTab = ref<'reconstructed' | 'packets'>('reconstructed')

async function loadFlows() {
  loading.value = true
  try { flows.value = await invoke<Flow[]>('get_flows') }
  catch (_) { flows.value = [] }
  loading.value = false
}

onMounted(() => {
  loadFlows()
  // 监听 Follow Stream 事件
  window.addEventListener('follow-stream', ((e: CustomEvent) => {
    const { src, srcPort, dst, dstPort } = e.detail
    // 在流列表中查找匹配的流并自动打开
    const found = flows.value.find(f =>
      (f.src === src && f.src_port === srcPort && f.dst === dst && f.dst_port === dstPort) ||
      (f.src === dst && f.src_port === dstPort && f.dst === src && f.dst_port === srcPort)
    )
    if (found) openFlow(found)
  }) as EventListener)
})
watch(() => props.refreshKey, () => { closeDetail(); loadFlows() })

async function openFlow(f: Flow) {
  showDetail.value = true
  detailLoading.value = true
  detail.value = null
  detailTab.value = 'reconstructed'
  try {
    detail.value = await invoke<FlowDetail>('get_flow_detail', {
      src: f.src, srcPort: f.src_port, dst: f.dst, dstPort: f.dst_port
    })
  } catch (_) { detail.value = null }
  detailLoading.value = false
}

function closeDetail() { showDetail.value = false; detail.value = null }

function fmtBytes(b: number): string {
  if (b > 1_000_000) return (b / 1_000_000).toFixed(1) + ' MB'
  if (b > 1_000) return (b / 1_000).toFixed(1) + ' KB'
  return b + ' B'
}

function flagsText(f: number): string {
  if (!f) return ''
  const parts: string[] = []
  if (f & 0x02) parts.push('SYN')
  if (f & 0x10) parts.push('ACK')
  if (f & 0x08) parts.push('PSH')
  if (f & 0x01) parts.push('FIN')
  if (f & 0x04) parts.push('RST')
  return parts.join(', ')
}
</script>

<template>
  <div class="flow-panel">
    <div class="flow-header">
      <span>TCP 流列表</span>
      <span class="flow-hint">点击流查看五元组、标志位与载荷预览</span>
      <span class="flow-count" v-if="!loading">{{ matchCount }} 个流</span>
    </div>

    <!-- 搜索框 -->
    <div class="flow-search">
      <input v-model="searchText" placeholder="搜索 IP:端口 / 域名 / HTTP 路径 / 端口号..." class="flow-input" />
      <span class="flow-search-hint" v-if="searchText && matchCount < flows.length">{{ matchCount }} / {{ flows.length }}</span>
    </div>

    <div v-if="loading" class="flow-loading">加载中...</div>
    <div v-else-if="filteredFlows.length === 0" class="flow-empty">
      {{ searchText ? '无匹配的流' : '暂无流数据（抓包或导入 PCAP 后自动生成）' }}
    </div>
    <div v-else class="flow-list">
      <div v-for="(f, i) in filteredFlows" :key="i" class="flow-card" @click="openFlow(f)">
        <div class="flow-row">
          <span class="flow-label">连接</span>
          <span class="flow-val">{{ f.src }}:{{ f.src_port }} → {{ f.dst }}:{{ f.dst_port }}</span>
        </div>
        <div class="flow-row">
          <span class="flow-label">数据</span>
          <span class="flow-val">{{ f.packets }} 包 · {{ fmtBytes(f.bytes) }}</span>
        </div>
        <div class="flow-row" v-if="f.http_method">
          <span class="flow-label">HTTP</span>
          <span class="flow-val">{{ f.http_method }} {{ f.http_path }}{{ f.http_status ? ' · ' + f.http_status : '' }}</span>
        </div>
        <div class="flow-row" v-if="f.tls_sni">
          <span class="flow-label">TLS</span>
          <span class="flow-val">{{ f.tls_sni }}</span>
        </div>
        <div class="flow-row" v-if="f.dns_query">
          <span class="flow-label">DNS</span>
          <span class="flow-val">{{ f.dns_query }}</span>
        </div>
      </div>
    </div>

    <!-- 会话详情弹窗 -->
    <Teleport to="body">
      <div v-if="showDetail" class="detail-overlay" @click.self="closeDetail">
        <div class="detail-window">
          <div class="detail-header">
            <span class="detail-title">流详情</span>
            <div class="detail-tabs">
              <button class="dt-tab" :class="{ active: detailTab === 'reconstructed' }" @click="detailTab = 'reconstructed'">载荷预览</button>
              <button class="dt-tab" :class="{ active: detailTab === 'packets' }" @click="detailTab = 'packets'">原始包</button>
            </div>
            <span class="detail-close" @click="closeDetail">✕</span>
          </div>
          <div class="detail-body">
            <div v-if="detailLoading" class="detail-loading">加载中...</div>
            <div v-else-if="!detail" class="detail-empty">无数据</div>
            <template v-else-if="detailTab === 'reconstructed'">
              <pre class="reconstructed-text" v-if="detail.reconstructed_text">{{ detail.reconstructed_text }}</pre>
              <div v-else class="detail-empty">无载荷预览（加密流量或非文本协议）</div>
            </template>
            <template v-else>
              <div class="detail-pkt-header">
                <span class="dph-dir">方向</span><span class="dph-ts">时间</span><span class="dph-seq">Seq</span><span class="dph-flags">Flags</span><span class="dph-len">载荷</span><span class="dph-info">信息</span>
              </div>
              <div v-for="p in detail.packets" :key="p.id" class="detail-pkt">
                <span class="dp-dir">{{ p.src === detail.packets[0]?.src ? '→' : '←' }}</span>
                <span class="dp-ts">{{ p.timestamp }}</span>
                <span class="dp-seq">{{ p.tcp_seq || '' }}</span>
                <span class="dp-flags">{{ flagsText(p.tcp_flags) }}</span>
                <span class="dp-plen">{{ p.tcp_payload_len || '' }}</span>
                <span class="dp-info">{{ p.info || p.payload_preview || '' }}</span>
              </div>
            </template>
          </div>
        </div>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.flow-panel { padding: 12px; overflow-y: auto; height: 100%; min-height: 0; }
.flow-header { font-size: 12px; font-weight: 600; color: var(--text); margin-bottom: 8px; letter-spacing: 0.2px; display: flex; align-items: center; gap: 8px; }
.flow-hint { font-size: 10px; font-weight: 400; color: var(--text-dim); }
.flow-count { margin-left: auto; font-size: 10px; color: var(--text-dim); font-family: 'SF Mono',monospace; }

/* 搜索框 */
.flow-search { display: flex; align-items: center; gap: 6px; margin-bottom: 8px; }
.flow-input { flex: 1; padding: 5px 10px; height: 30px; background: var(--bg); border: 1px solid var(--border); border-radius: 5px; color: var(--text); font-size: 12px; outline: none; font-family: inherit; }
.flow-input:focus { border-color: var(--accent); }
.flow-input::placeholder { color: var(--text-dim); }
.flow-search-hint { font-size: 9px; color: var(--text-dim); font-family: 'SF Mono',monospace; white-space: nowrap; }

.flow-loading, .flow-empty { font-size: 11px; color: var(--text-dim); text-align: center; padding: 24px; }
.flow-list { display: flex; flex-direction: column; gap: 6px; }
.flow-card { background: var(--bg); border: 1px solid var(--border-light); border-radius: 6px; padding: 8px 10px; cursor: pointer; transition: border-color .15s, box-shadow .15s; }
.flow-card:hover { border-color: var(--accent-border); box-shadow: 0 0 0 1px var(--accent-bg); }
.flow-row { display: flex; gap: 6px; font-size: 11px; padding: 1px 0; }
.flow-label { color: var(--text-dim); min-width: 36px; flex-shrink: 0; font-weight: 500; }
.flow-val { color: var(--text-secondary); font-family: 'SF Mono', monospace; word-break: break-all; }

/* 会话详情弹窗 */
.detail-overlay { position: fixed; inset: 0; z-index: 2000; background: rgba(0,0,0,0.5); display: flex; align-items: center; justify-content: center; }
.detail-window { width: 720px; max-width: 90vw; height: 520px; max-height: 80vh; display: flex; flex-direction: column; background: var(--bg-surface); border: 1px solid var(--border); border-radius: 8px; box-shadow: var(--shadow-lg); overflow: hidden; }
.detail-header { display: flex; align-items: center; gap: 10px; padding: 8px 12px; border-bottom: 1px solid var(--border); flex-shrink: 0; }
.detail-title { font-size: 13px; font-weight: 600; color: var(--text); }
.detail-tabs { display: flex; gap: 1px; background: var(--bg); border: 1px solid var(--border); border-radius: 4px; padding: 2px; margin-left: auto; }
.dt-tab { border: none; background: transparent; color: var(--text-dim); font-size: 10px; font-weight: 600; padding: 2px 10px; height: 22px; border-radius: 3px; cursor: pointer; font-family: inherit; }
.dt-tab.active { background: var(--bg-elevated); color: var(--text); }
.detail-close { width: 22px; height: 22px; display: flex; align-items: center; justify-content: center; border-radius: 4px; cursor: pointer; font-size: 14px; color: var(--text-dim); flex-shrink: 0; }
.detail-close:hover { background: var(--bg-hover); color: var(--text); }
.detail-body { flex: 1; overflow-y: auto; padding: 12px; }
.detail-loading, .detail-empty { font-size: 11px; color: var(--text-dim); text-align: center; padding: 32px; }
.reconstructed-text { font-family: 'SF Mono','JetBrains Mono',monospace; font-size: 11px; line-height: 1.5; color: var(--text-secondary); white-space: pre-wrap; word-break: break-all; background: var(--bg); padding: 10px; border-radius: 4px; border: 1px solid var(--border-light); }

.detail-pkt { display: flex; gap: 6px; font-size: 10px; padding: 3px 6px; font-family: 'SF Mono',monospace; border-bottom: 1px solid var(--border-light); align-items: center; }
.detail-pkt:hover { background: var(--bg-hover); }
.dp-dir { width: 14px; color: var(--accent); font-weight: 700; flex-shrink: 0; }
.dp-ts { width: 60px; color: var(--text-dim); flex-shrink: 0; }
.dp-seq { width: 52px; color: var(--text-dim); flex-shrink: 0; font-size: 9px; }
.dp-flags { width: 74px; color: var(--blue); flex-shrink: 0; font-size: 9px; white-space: nowrap; overflow: hidden; }
.dp-plen { width: 36px; color: var(--text-dim); text-align: right; flex-shrink: 0; }
.dp-info { color: var(--text-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.detail-pkt-header { display: flex; gap: 6px; font-size: 9px; padding: 2px 6px; font-family: 'SF Mono',monospace; color: var(--text-dim); font-weight: 600; border-bottom: 1px solid var(--border); }
.dph-dir { width: 14px; flex-shrink: 0; }
.dph-ts { width: 60px; flex-shrink: 0; }
.dph-seq { width: 52px; flex-shrink: 0; }
.dph-flags { width: 74px; flex-shrink: 0; }
.dph-len { width: 36px; text-align: right; flex-shrink: 0; }
.dph-info { flex: 1; }
</style>

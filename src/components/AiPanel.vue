<script setup lang="ts">
import { ref, watch, nextTick, onMounted, onUnmounted, useTemplateRef } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { save } from '@tauri-apps/plugin-dialog'
import type { Packet, AiAnalysis } from '../types'

const props = defineProps<{ packets: Packet[]; isAnalyzing: boolean; preset?: string }>()
const emit = defineEmits<{ 'finishAnalyze': []; 'needConfig': [] }>()

function isAuthError(msg: string): boolean {
  return msg.includes('未配置 API Key') || msg.includes('认证失败') || msg.includes('401')
}

interface ChatMsg { role: 'user' | 'ai'; text: string; loading?: boolean; ts: number }

const result = ref<AiAnalysis | null>(null)
const isLoading = ref(false)
const chatInput = ref('')
const chatList = ref<ChatMsg[]>([])
const isChatLoading = ref(false)
const chatScroller = useTemplateRef<HTMLElement>('chatScroller')
const activeTab = ref<'analysis' | 'chat'>('analysis')

// 流式输出相关
const streamText = ref('')
const presetHint = ref<string>('')

let unlistenToken: (() => void) | null = null
let unlistenDone: (() => void) | null = null

onMounted(async () => {
  unlistenToken = await listen<string>('ai-token', (event) => {
    streamText.value += event.payload
    if (activeTab.value === 'analysis') {
      // 分析模式下实时显示流式文本
    }
    nextTick(() => scrollToBottom())
  })
  unlistenDone = await listen<string>('ai-done', (event) => {
    // 分析完成，尝试解析 JSON
    const fullText = event.payload
    try {
      result.value = JSON.parse(fullText)
    } catch {
      // 如果不是 JSON，显示原始文本
      result.value = { summary: fullText.slice(0, 200), findings: [], top_endpoints: [], total_risk_score: 0 }
    }
    streamText.value = ''
  })
})

onUnmounted(() => {
  unlistenToken?.()
  unlistenDone?.()
})

watch(() => props.isAnalyzing, async (val) => {
  if (!val || !props.packets.length) return
  isLoading.value = true
  result.value = null
  streamText.value = ''
  activeTab.value = 'analysis'

  const presetMap: Record<string, string> = {
    '安全审计': '正在执行安全审计：检测异常连接、可疑 IP、明文传输…',
    '性能诊断': '正在执行性能诊断：分析重传率、延迟、吞吐量瓶颈…',
    '合规检查': '正在执行合规检查：检查加密传输、敏感数据外泄…',
  }
  presetHint.value = props.preset ? (presetMap[props.preset] || `正在分析（${props.preset}）…`) : ''

  try {
    await invoke<string>('ai_analyze', { preset: props.preset || '' })
  } catch (e) {
    const msg = String(e)
    result.value = { summary: '分析失败: ' + msg, findings: [], top_endpoints: [], total_risk_score: 0 }
    if (isAuthError(msg)) emit('needConfig')
  }
  isLoading.value = false
  emit('finishAnalyze')
})

async function sendChat() {
  const q = chatInput.value.trim()
  if (!q || isChatLoading.value) return
  chatInput.value = ''
  activeTab.value = 'chat'
  const ts = Date.now()
  chatList.value.push({ role: 'user', text: q, ts })
  isChatLoading.value = true
  const aiMsgIdx = chatList.value.length
  chatList.value.push({ role: 'ai', text: '', loading: true, ts: Date.now() })
  await nextTick(); scrollToBottom()

  // 流式更新最后一条消息
  let accumulated = ''
  const tokenUnlisten = await listen<string>('ai-token', (event) => {
    accumulated += event.payload
    chatList.value[aiMsgIdx] = { role: 'ai', text: accumulated, ts: Date.now() }
    nextTick(() => scrollToBottom())
  })
  const doneUnlisten = await listen<string>('ai-done', (event) => {
    chatList.value[aiMsgIdx] = { role: 'ai', text: event.payload || accumulated, ts: Date.now() }
    tokenUnlisten()
    doneUnlisten()
  })

  try {
    await invoke<string>('ai_chat', { query: q })
  } catch (e) {
    const msg = String(e)
    chatList.value[aiMsgIdx] = { role: 'ai', text: '错误: ' + msg, ts: Date.now() }
    tokenUnlisten()
    doneUnlisten()
    if (isAuthError(msg)) emit('needConfig')
  }
  isChatLoading.value = false
  await nextTick(); scrollToBottom()
}

function scrollToBottom() {
  if (chatScroller.value) chatScroller.value.scrollTop = chatScroller.value.scrollHeight
}

async function clearChat() {
  chatList.value = []
  try { await invoke('clear_chat_history') } catch (_) {}
}

function severityColor(s: string): string {
  const m: Record<string,string> = { critical:'var(--red)', high:'var(--red)', medium:'var(--orange)', low:'var(--blue)' }
  return m[s] || 'var(--text-dim)'
}
function severityBg(s: string): string {
  const m: Record<string,string> = { critical:'var(--red-bg)', high:'var(--red-bg)', medium:'var(--orange-bg)', low:'var(--blue-bg)' }
  return m[s] || 'transparent'
}
function categoryLabel(c: string): string {
  const m: Record<string,string> = { security:'安全', performance:'性能', compliance:'合规' }
  return m[c] || c
}

// ── 导出 AI 分析报告 ──
const exporting = ref(false)

function esc(v: unknown): string {
  return String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] || c))
}

function buildReportHtml(r: AiAnalysis): string {
  const total = props.packets.length
  const bytes = props.packets.reduce((s, p) => s + p.length, 0)
  const protoMap: Record<string, number> = {}
  props.packets.forEach(p => { protoMap[p.protocol] = (protoMap[p.protocol] || 0) + 1 })
  const protos = Object.entries(protoMap).sort((a, b) => b[1] - a[1]).slice(0, 8)
  const protoRows = protos.map(([name, count]) =>
    `<tr><td>${esc(name)}</td><td class="num">${count}</td><td class="num">${total ? (count / total * 100).toFixed(1) : '0.0'}%</td></tr>`
  ).join('')

  const scoreColor = r.total_risk_score > 60 ? '#e5484d' : r.total_risk_score > 30 ? '#f5a524' : '#30a46c'
  const findings = (r.findings || []).map((f) => {
    const colorMap: Record<string, string> = { critical: '#e5484d', high: '#e5484d', medium: '#f5a524', low: '#5b7cfa' }
    const color = colorMap[f.severity] || '#9ca3af'
    return `<div class="finding" style="border-left-color:${color}">
      <div class="finding-head">
        <span class="tag">${esc(categoryLabel(f.category))}</span>
        <span class="sev" style="color:${color}">${esc(f.severity)}</span>
        ${f.mitre_id ? `<span class="mitre">${esc(f.mitre_id)}</span>` : ''}
      </div>
      <div class="finding-title">${esc(f.title)}</div>
      <div class="finding-detail">${esc(f.detail)}</div>
      <div class="evidence">${esc(f.evidence)}</div>
      <div class="recommend">建议：${esc(f.recommendation)}</div>
    </div>`
  }).join('')

  const endpoints = (r.top_endpoints || []).map(e => `<li><code>${esc(e)}</code></li>`).join('')

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>DeepPacket AI 分析报告</title>
<style>
  body { font-family: -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif; max-width: 880px; margin: 40px auto; padding: 0 24px; color: #1c1e22; line-height: 1.65; }
  h1 { font-size: 24px; border-bottom: 2px solid #5b7cfa; padding-bottom: 10px; margin-bottom: 6px; }
  h2 { font-size: 17px; margin: 28px 0 10px; }
  .meta { color: #6b7280; font-size: 13px; }
  .overview { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin: 18px 0; }
  .card { border: 1px solid #e5e7eb; border-radius: 6px; padding: 12px; text-align: center; }
  .card .v { font-size: 20px; font-weight: 700; }
  .card .k { font-size: 12px; color: #6b7280; margin-top: 2px; }
  .score { display: flex; align-items: center; gap: 14px; margin: 18px 0; }
  .score .n { font-size: 30px; font-weight: 700; color: ${scoreColor}; }
  .bar { flex: 1; height: 10px; background: #e5e7eb; border-radius: 5px; overflow: hidden; }
  .bar > div { height: 100%; width: ${Math.max(0, Math.min(100, r.total_risk_score))}%; background: ${scoreColor}; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { border: 1px solid #e5e7eb; padding: 6px 10px; text-align: left; }
  th { background: #f6f8fa; font-weight: 600; }
  td.num { text-align: right; font-variant-numeric: tabular-nums; }
  .finding { border: 1px solid #e5e7eb; border-left: 4px solid; border-radius: 6px; padding: 12px 14px; margin: 10px 0; background: #fafbfc; page-break-inside: avoid; }
  .finding-head { display: flex; align-items: center; gap: 8px; margin-bottom: 4px; }
  .tag { font-size: 11px; color: #6b7280; text-transform: uppercase; letter-spacing: .3px; }
  .sev { font-size: 11px; font-weight: 700; text-transform: uppercase; }
  .mitre { font-size: 11px; color: #5b7cfa; background: #eef2ff; padding: 0 6px; border-radius: 3px; margin-left: auto; }
  .finding-title { font-size: 15px; font-weight: 600; margin-bottom: 3px; }
  .finding-detail { font-size: 13px; color: #374151; }
  .evidence { font-family: "SF Mono", Consolas, monospace; font-size: 12px; color: #4b5563; background: #f3f4f6; padding: 6px 8px; border-radius: 4px; margin: 6px 0; word-break: break-all; }
  .recommend { font-size: 13px; color: #15803d; }
  .empty { color: #9ca3af; font-size: 13px; }
  ul.endpoints { padding-left: 20px; font-size: 13px; }
  ul.endpoints code { background: #f3f4f6; padding: 1px 5px; border-radius: 3px; }
  footer { margin-top: 36px; padding-top: 12px; border-top: 1px solid #e5e7eb; color: #9ca3af; font-size: 12px; }
  @media print { body { margin: 0; max-width: none; } }
</style>
</head>
<body>
  <h1>DeepPacket AI 流量分析报告</h1>
  <div class="meta">生成时间：${esc(new Date().toLocaleString())} · 分析数据包：${total} 个</div>

  <div class="overview">
    <div class="card"><div class="v">${total}</div><div class="k">数据包</div></div>
    <div class="card"><div class="v">${(bytes / 1024).toFixed(1)} KB</div><div class="k">总流量</div></div>
    <div class="card"><div class="v">${protos.length}</div><div class="k">协议种类</div></div>
  </div>

  <h2>风险评分</h2>
  <div class="score">
    <div class="n">${r.total_risk_score}<span style="font-size:14px;color:#9ca3af">/100</span></div>
    <div class="bar"><div></div></div>
  </div>

  <h2>总结</h2>
  <p>${esc(r.summary) || '<span class="empty">无</span>'}</p>

  <h2>发现</h2>
  ${findings || '<p class="empty">本次分析未产生结构化发现。</p>'}

  ${endpoints ? `<h2>关键端点</h2><ul class="endpoints">${endpoints}</ul>` : ''}

  <h2>协议分布</h2>
  <table>
    <thead><tr><th>协议</th><th class="num">包数</th><th class="num">占比</th></tr></thead>
    <tbody>${protoRows || '<tr><td colspan="3" class="empty">无数据</td></tr>'}</tbody>
  </table>

  <footer>由 DeepPacket AI 生成。报告内容由大模型基于抓包数据生成，请结合人工判断使用。</footer>
</body>
</html>`
}

async function exportAiReport() {
  if (!result.value || exporting.value) return
  exporting.value = true
  try {
    const date = new Date().toISOString().slice(0, 10)
    const filePath = await save({
      filters: [{ name: 'HTML 报告', extensions: ['html'] }],
      defaultPath: `deeppacket-ai-report-${date}.html`,
    })
    if (!filePath) return
    await invoke('write_file', { path: filePath, content: buildReportHtml(result.value) })
  } catch (e) {
    console.error('导出报告失败:', e)
  } finally {
    exporting.value = false
  }
}
</script>

<template>
  <div class="ai-panel">
    <div class="ai-panel-header">
      <div class="brain">◇</div>
      <div class="ai-tabs">
        <button class="ai-tab" :class="{ active: activeTab === 'analysis' }" @click="activeTab = 'analysis'">分析</button>
        <button class="ai-tab" :class="{ active: activeTab === 'chat' }" @click="activeTab = 'chat'">问答</button>
      </div>
      <button v-if="activeTab === 'analysis' && result" class="btn-export-report" :disabled="exporting" @click="exportAiReport" title="导出 HTML 报告">
        {{ exporting ? '导出中…' : '⇩ 导出报告' }}
      </button>
      <button v-if="activeTab === 'chat' && chatList.length > 0" class="btn-clear-chat" @click="clearChat" title="清空对话">🗑</button>
    </div>

    <template v-if="activeTab === 'analysis'">
      <div class="ai-content" v-if="!result && !isLoading && !streamText">
        <div class="ai-empty">
          <div class="icon-big">◇</div>
          <div>抓取流量后点击上方</div>
          <div style="font-weight:600;color:var(--accent);margin-top:2px">AI 分析</div>
          <div style="margin-top:6px;font-size:10px">威胁检测 · 协议分析 · 生成报告</div>
        </div>
      </div>
      <div v-if="isLoading || streamText" class="ai-content ai-loading-wrap">
        <div class="ai-loading">
          <div class="spinner"></div>
          <span>{{ presetHint || `正在分析 ${props.packets.length} 个数据包...` }}</span>
        </div>
        <!-- 流式输出实时显示 -->
        <div v-if="streamText" class="stream-text">{{ streamText }}</div>
      </div>
      <div v-if="result" class="ai-content">
        <!-- 风险评分 -->
        <div class="score-bar">
          <div class="score-label">风险评分</div>
          <div class="score-value" :style="{ color: result.total_risk_score > 60 ? 'var(--red)' : result.total_risk_score > 30 ? 'var(--orange)' : 'var(--green)' }">{{ result.total_risk_score }}/100</div>
          <div class="score-track"><div class="score-fill" :style="{ width: result.total_risk_score + '%', background: result.total_risk_score > 60 ? 'var(--red)' : result.total_risk_score > 30 ? 'var(--orange)' : 'var(--green)' }"></div></div>
        </div>

        <!-- 总结 -->
        <div class="ai-card"><div class="card-label" style="color:var(--accent)">📋 总结</div><div class="card-body">{{ result.summary }}</div></div>

        <!-- 发现列表 -->
        <div v-for="(f, i) in result.findings" :key="i" class="finding-card" :style="{ borderLeftColor: severityColor(f.severity) }">
          <div class="finding-header">
            <span class="finding-category">{{ categoryLabel(f.category) }}</span>
            <span class="finding-severity" :style="{ background: severityBg(f.severity), color: severityColor(f.severity) }">{{ f.severity }}</span>
            <span v-if="f.mitre_id" class="finding-mitre">{{ f.mitre_id }}</span>
          </div>
          <div class="finding-title">{{ f.title }}</div>
          <div class="finding-detail">{{ f.detail }}</div>
          <div class="finding-evidence">{{ f.evidence }}</div>
          <div class="finding-recommend">💡 {{ f.recommendation }}</div>
        </div>

        <!-- 端点 -->
        <div class="ai-card" v-if="result.top_endpoints && result.top_endpoints.length">
          <div class="card-label" style="color:var(--blue)">🔗 关键端点</div>
          <div class="card-body"><div v-for="ep in result.top_endpoints" :key="ep" style="font-family:'SF Mono',monospace;font-size:10px;padding:2px 0">{{ ep }}</div></div>
        </div>
      </div>
    </template>

    <!-- 问答页 -->
    <template v-if="activeTab === 'chat'">
      <div class="chat-scroller" ref="chatScroller" v-if="chatList.length > 0">
        <div v-for="(m, i) in chatList" :key="i" class="msg" :class="'msg-' + m.role">
          <div class="msg-avatar">{{ m.role === 'user' ? '你' : 'AI' }}</div>
          <div class="msg-bubble">
            <div v-if="m.loading && !m.text" class="msg-loading"><span class="dot-pulse"></span><span class="dot-pulse"></span><span class="dot-pulse"></span></div>
            <div v-else class="msg-text">{{ m.text }}</div>
          </div>
        </div>
      </div>
      <div class="chat-empty" v-else>
        <div class="icon-big">💬</div>
        <div>在下方输入问题</div>
        <div style="font-size:10px;margin-top:4px;color:var(--text-dim)">例如：哪个 IP 流量最大？发了什么数据？</div>
      </div>
    </template>

    <div class="chat-bar">
      <input v-model="chatInput" placeholder="问 AI 关于流量的问题..." @keydown.enter="sendChat" :disabled="isChatLoading" />
      <button class="btn btn-send" :disabled="!chatInput.trim() || isChatLoading" @click="sendChat"><span v-if="isChatLoading" class="dot-pulse"></span><span v-else>发送</span></button>
    </div>
  </div>
</template>

<style scoped>
.ai-panel { width: 340px; min-width: 340px; min-height: 0; display: flex; flex-direction: column; background: var(--bg-surface); border-left: 1px solid var(--border); }

.ai-panel-header { padding: 6px 10px; border-bottom: 1px solid var(--border); display: flex; align-items: center; gap: 8px; }
.ai-panel-header .brain { width: 16px; height: 16px; background: var(--accent); border-radius: 3px; display: flex; align-items: center; justify-content: center; font-size: 8px; color: #fff; font-weight: 800; flex-shrink: 0; }

.ai-tabs { display: flex; gap: 1px; background: var(--bg); border: 1px solid var(--border); border-radius: 4px; padding: 2px; }
.ai-tab { border: none; background: transparent; color: var(--text-dim); font-size: 10px; font-weight: 600; padding: 2px 10px; height: 22px; border-radius: 3px; cursor: pointer; font-family: inherit; transition: .1s; }
.ai-tab.active { background: var(--bg-elevated); color: var(--text); }
.ai-tab:hover { color: var(--text-secondary); }

.ai-content { flex: 1; min-height: 0; overflow-y: auto; padding: 10px; display: flex; flex-direction: column; gap: 5px; }
.chat-scroller { flex: 1; min-height: 0; overflow-y: auto; padding: 10px; display: flex; flex-direction: column; gap: 8px; }
.chat-empty { flex: 1; min-height: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; color: var(--text-dim); font-size: 12px; }
.chat-empty .icon-big { font-size: 28px; margin-bottom: 8px; opacity: 0.3; }

.ai-empty { text-align: center; padding: 32px 12px; color: var(--text-dim); font-size: 12px; line-height: 1.6; }
.ai-empty .icon-big { font-size: 24px; margin-bottom: 10px; opacity: 0.3; }

.ai-card { background: var(--bg); border: 1px solid var(--border-light); border-radius: 6px; padding: 10px; animation: fadeIn 150ms ease both; }
.ai-card:nth-child(2) { animation-delay: 30ms; }
.ai-card:nth-child(3) { animation-delay: 60ms; }
.ai-card:nth-child(4) { animation-delay: 90ms; }
@keyframes fadeIn { from { opacity: 0; transform: translateY(2px); } to { opacity: 1; transform: translateY(0); } }
.ai-card .card-label { font-size: 10px; font-weight: 600; margin-bottom: 3px; display: flex; align-items: center; gap: 4px; }
.ai-card .card-body { font-size: 12px; line-height: 1.6; color: var(--text-secondary); }

/* ── 风险评分条 ── */
.score-bar { background: var(--bg); border: 1px solid var(--border-light); border-radius: 6px; padding: 10px; display: flex; align-items: center; gap: 8px; }
.score-label { font-size: 10px; font-weight: 600; color: var(--text-dim); white-space: nowrap; }
.score-value { font-size: 16px; font-weight: 700; font-family: 'SF Mono',monospace; min-width: 50px; }
.score-track { flex: 1; height: 6px; background: var(--border-light); border-radius: 3px; overflow: hidden; }
.score-fill { height: 100%; border-radius: 3px; transition: width .5s; }

/* ── 发现卡片 ── */
.finding-card { background: var(--bg); border: 1px solid var(--border-light); border-left: 3px solid; border-radius: 6px; padding: 10px; animation: fadeIn 150ms ease both; margin-bottom: 4px; }
.finding-header { display: flex; align-items: center; gap: 4px; margin-bottom: 4px; }
.finding-category { font-size: 9px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.2px; color: var(--text-dim); }
.finding-severity { font-size: 8px; font-weight: 700; padding: 0 4px; border-radius: 2px; text-transform: uppercase; }
.finding-mitre { font-size: 8px; font-weight: 600; color: var(--accent); background: var(--accent-bg); padding: 0 4px; border-radius: 2px; margin-left: auto; }
.finding-title { font-size: 12px; font-weight: 600; color: var(--text); margin-bottom: 2px; }
.finding-detail { font-size: 11px; color: var(--text-secondary); line-height: 1.5; margin-bottom: 2px; }
.finding-evidence { font-size: 10px; color: var(--text-dim); font-family: 'SF Mono',monospace; padding: 3px 6px; background: var(--bg-surface); border-radius: 3px; margin: 3px 0; }
.finding-recommend { font-size: 11px; color: var(--green); line-height: 1.4; margin-top: 3px; }

.ai-loading { display: flex; align-items: center; justify-content: center; gap: 6px; padding: 12px; color: var(--text-dim); font-size: 11px; }
.ai-loading-wrap { align-items: stretch; }
.spinner { width: 12px; height: 12px; border: 1.5px solid var(--border); border-top-color: var(--accent); border-radius: 50%; animation: spin .5s linear infinite; flex-shrink: 0; }
@keyframes spin { to { transform: rotate(360deg); } }

/* ── 流式输出 ── */
.stream-text { font-size: 11px; color: var(--text-secondary); line-height: 1.5; padding: 8px; background: var(--bg); border: 1px solid var(--border-light); border-radius: 4px; white-space: pre-wrap; word-break: break-all; max-height: 300px; overflow-y: auto; }

/* ── 聊天消息 ── */
.msg { display: flex; gap: 6px; align-items: flex-start; }
.msg-user { flex-direction: row-reverse; }
.msg-avatar { width: 22px; height: 22px; border-radius: 4px; display: flex; align-items: center; justify-content: center; font-size: 9px; font-weight: 700; flex-shrink: 0; margin-top: 2px; }
.msg-user .msg-avatar { background: var(--accent); color: #fff; }
.msg-ai .msg-avatar { background: var(--bg-elevated); color: var(--text-secondary); border: 1px solid var(--border); }
.msg-bubble { padding: 6px 10px; border-radius: 6px; font-size: 12px; line-height: 1.5; max-width: calc(100% - 32px); word-break: break-word; white-space: pre-wrap; }
.msg-user .msg-bubble { background: var(--accent); color: #fff; border-bottom-right-radius: 2px; }
.msg-ai .msg-bubble { background: var(--bg); color: var(--text-secondary); border: 1px solid var(--border-light); border-bottom-left-radius: 2px; }
.msg-text { white-space: pre-wrap; }
.msg-loading { display: flex; gap: 4px; padding: 4px 0; }
.dot-pulse { width: 6px; height: 6px; border-radius: 50%; background: var(--text-dim); animation: pulse 1.2s ease-in-out infinite; }
.dot-pulse:nth-child(2) { animation-delay: 0.2s; }
.dot-pulse:nth-child(3) { animation-delay: 0.4s; }
@keyframes pulse { 0%, 60%, 100% { opacity: 0.3; transform: scale(0.8); } 30% { opacity: 1; transform: scale(1.2); } }

.chat-bar { padding: 6px 10px; border-top: 1px solid var(--border); display: flex; gap: 6px; align-items: center; }
.chat-bar input { flex: 1; padding: 5px 10px; height: 28px; background: var(--bg); border: 1px solid var(--border); border-radius: 5px; color: var(--text); font-size: 12px; outline: none; font-family: inherit; }
.chat-bar input:focus { border-color: var(--accent); }
.chat-bar input::placeholder { color: var(--text-dim); }
.chat-bar input:disabled { opacity: 0.5; }
.btn-send { min-width: 50px; display: inline-flex; align-items: center; justify-content: center; }
.btn-clear-chat { border: none; background: transparent; color: var(--text-dim); cursor: pointer; font-size: 12px; padding: 2px 4px; border-radius: 3px; margin-left: auto; }
.btn-clear-chat:hover { color: var(--red); background: var(--red-bg, rgba(255,0,0,0.1)); }
.btn-export-report { margin-left: auto; border: 1px solid var(--border); background: var(--bg); color: var(--text-secondary); font-size: 10px; height: 22px; padding: 0 8px; border-radius: 4px; cursor: pointer; font-family: inherit; white-space: nowrap; }
.btn-export-report:hover { border-color: var(--accent); color: var(--accent); }
.btn-export-report:disabled { opacity: 0.5; cursor: not-allowed; }
</style>

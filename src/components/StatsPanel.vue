<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import type { Packet } from '../types'
const props = defineProps<{ packets: Packet[] }>()

const dist = computed(() => { const c: Record<string,number> = {}; props.packets.forEach(p => { c[p.protocol] = (c[p.protocol]||0)+1 }); return Object.entries(c).sort((a,b)=>b[1]-a[1]) })
const talkers = computed(() => { const c: Record<string,number> = {}; props.packets.forEach(p => { c[p.src] = (c[p.src]||0)+1; c[p.dst] = (c[p.dst]||0)+1 }); return Object.entries(c).sort((a,b)=>b[1]-a[1]).slice(0,10) })
const totalBytes = computed(() => props.packets.reduce((s,p) => s + p.length, 0))
const avgSize = computed(() => props.packets.length ? Math.round(totalBytes.value / props.packets.length) : 0)
const colors = ['#34d399','#fb923c','#7c9cff','#c084fc','#5eead4','#a78bfa','#f87171','#fbbf24']

// v1.0 不加载 GeoLite2 数据库，只标注内网地址，避免出现永远为空的归属地列
function getGeo(ip: string): string {
  if (ip.startsWith('192.168.') || ip.startsWith('10.') || ip.startsWith('169.254.') || ip.startsWith('fe80:') || ip === '::1') return '内网'
  if (ip.startsWith('172.')) {
    const second = Number(ip.split('.')[1])
    if (second >= 16 && second <= 31) return '内网'
  }
  return ''
}

// IO Graph 时间序列
const timeSeries = ref<{ time: string; count: number }[]>([])
const tsLoading = ref(true)
onMounted(async () => {
  try {
    const data = await invoke<[string, number][]>('get_time_series')
    timeSeries.value = data.map(([t, c]) => ({ time: t, count: c }))
  } catch (_) {}
  tsLoading.value = false
})

// 带宽图：从前端 packets 计算 KB/s 时间序列
const bandwidthSeries = computed(() => {
  const pkts = props.packets
  if (pkts.length < 2) return []
  // 按秒分桶
  const buckets = new Map<string, number>()
  for (const p of pkts) {
    const sec = p.timestamp.length >= 8 ? p.timestamp.slice(0, 8) : p.timestamp
    buckets.set(sec, (buckets.get(sec) || 0) + p.length)
  }
  const sorted = [...buckets.entries()].sort((a, b) => a[0].localeCompare(b[0]))
  // 转为 KB/s
  return sorted.map(([time, bytes]) => ({ time, kbps: +(bytes / 1024).toFixed(2) }))
})
function maxKbps(): number {
  if (bandwidthSeries.value.length === 0) return 0
  return Math.max(...bandwidthSeries.value.map(d => d.kbps), 0.01)
}
function fmtKbps(v: number): string {
  if (v >= 1024) return (v / 1024).toFixed(1) + ' MB/s'
  if (v >= 1) return v.toFixed(1) + ' KB/s'
  return (v * 1024).toFixed(0) + ' B/s'
}

function maxCount(): number {
  if (timeSeries.value.length === 0) return 0
  return Math.max(...timeSeries.value.map(d => d.count), 1)
}
</script>

<template>
  <div class="stats-panel">
    <div v-if="packets.length === 0" class="stats-empty">暂无数据，先抓包、导入 PCAP，或点击顶部「◈ 示例」</div>
    <div v-else class="stats-content">
      <div class="stats-overview">
        <div class="stat-card"><div class="num">{{ props.packets.length }}</div><div class="label">总包数</div></div>
        <div class="stat-card"><div class="num">{{ (totalBytes/1024).toFixed(1) }} KB</div><div class="label">总流量</div></div>
        <div class="stat-card"><div class="num">{{ avgSize }}</div><div class="label">平均包长</div></div>
        <div class="stat-card"><div class="num">{{ dist.length }}</div><div class="label">协议数</div></div>
      </div>

      <!-- 带宽图 -->
      <div class="stats-section" v-if="bandwidthSeries.length > 0">
        <div class="stats-section-title">带宽图 (KB/s)</div>
        <div class="io-graph">
          <div class="io-chart">
            <div v-for="(d, i) in bandwidthSeries" :key="i" class="io-bar bw-bar" :style="{ height: (d.kbps / maxKbps() * 100) + '%' }" :title="`${d.time}: ${fmtKbps(d.kbps)}`">
              <span class="io-tooltip">{{ fmtKbps(d.kbps) }}</span>
            </div>
          </div>
          <div class="io-labels">
            <template v-for="(d, i) in bandwidthSeries">
              <span :key="'bl'+i" class="io-label" v-if="i % Math.ceil(bandwidthSeries.length / 8) === 0">{{ d.time }}</span>
            </template>
          </div>
        </div>
        <div class="bw-legend">
          <span>峰值 <strong>{{ fmtKbps(maxKbps()) }}</strong></span>
          <span>平均 <strong>{{ fmtKbps(bandwidthSeries.reduce((s,d)=>s+d.kbps,0) / bandwidthSeries.length) }}</strong></span>
        </div>
      </div>

      <!-- IO Graph 包数/分钟 -->
      <div class="stats-section">
        <div class="stats-section-title">IO Graph (包数/分钟)</div>
        <div v-if="tsLoading" style="font-size:11px;color:var(--text-dim);padding:12px">加载中...</div>
        <div v-else-if="timeSeries.length === 0" style="font-size:11px;color:var(--text-dim);padding:12px">暂无时间序列数据</div>
        <div v-else class="io-graph">
          <div class="io-chart">
            <div v-for="(d, i) in timeSeries" :key="i" class="io-bar" :style="{ height: (d.count / maxCount() * 100) + '%' }" :title="`${d.time}: ${d.count} 包`">
              <span class="io-tooltip">{{ d.count }}</span>
            </div>
          </div>
          <div class="io-labels">
            <template v-for="(d, i) in timeSeries">
              <span :key="'l'+i" class="io-label" v-if="i % Math.ceil(timeSeries.length / 10) === 0">{{ d.time }}</span>
            </template>
          </div>
        </div>
      </div>

      <div class="stats-section"><div class="stats-section-title">协议分布</div>
        <div class="bar-chart">
          <div v-for="([p,c],i) in dist" :key="p" class="bar-row">
            <span class="label">{{ p }}</span>
            <div class="track"><div class="fill" :style="{ width: (c / dist[0][1] * 100) + '%', background: colors[i % colors.length] }"></div></div>
            <span class="count">{{ c }}</span>
            <span class="pct">{{ (c / props.packets.length * 100).toFixed(1) }}%</span>
          </div>
        </div>
      </div>
      <div class="stats-section"><div class="stats-section-title">最活跃主机</div>
        <div class="talker-list">
          <div v-for="([ip,c],i) in talkers" :key="ip" class="talker-row">
            <span class="rank">#{{ i+1 }}</span>
            <span class="ip">{{ ip }}</span>
            <span class="geo" v-if="getGeo(ip)">{{ getGeo(ip) }}</span>
            <span class="count">{{ c }} 包</span>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.stats-panel { flex: 1; min-height: 0; overflow-y: auto; padding: 16px; }
.stats-empty { text-align: center; color: var(--text-dim); font-size: 12px; padding: 48px 16px; }
.stats-content { max-width: 600px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }
.stats-overview { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; }
.stat-card { background: var(--bg); border: 1px solid var(--border-light); border-radius: 6px; padding: 12px; text-align: center; }
.stat-card .num { font-size: 18px; font-weight: 700; color: var(--text); font-family: 'SF Mono', monospace; }
.stat-card .label { font-size: 10px; color: var(--text-dim); margin-top: 2px; }
.stats-section { background: var(--bg); border: 1px solid var(--border-light); border-radius: 6px; padding: 12px; }
.stats-section-title { font-size: 11px; font-weight: 600; color: var(--text-dim); margin-bottom: 10px; letter-spacing: 0.2px; text-transform: uppercase; }

/* IO Graph */
.io-graph { padding: 4px 0; }
.io-chart { display: flex; align-items: flex-end; gap: 2px; height: 80px; border-bottom: 1px solid var(--border-light); padding-bottom: 2px; }
.io-bar { flex: 1; min-width: 4px; background: var(--accent); border-radius: 2px 2px 0 0; opacity: 0.7; transition: opacity .15s; position: relative; cursor: pointer; }
.io-bar.bw-bar { background: var(--green); }
.io-bar:hover { opacity: 1; }
.io-tooltip { position: absolute; top: -18px; left: 50%; transform: translateX(-50%); font-size: 9px; color: var(--text); background: var(--bg-elevated); padding: 1px 4px; border-radius: 2px; white-space: nowrap; opacity: 0; pointer-events: none; transition: opacity .15s; }
.io-bar:hover .io-tooltip { opacity: 1; }
.io-labels { display: flex; gap: 2px; margin-top: 2px; }
.io-label { flex: 0 0 auto; font-size: 8px; color: var(--text-dim); }

.bw-legend { display: flex; gap: 16px; font-size: 10px; color: var(--text-dim); margin-top: 4px; }
.bw-legend strong { color: var(--text-secondary); font-weight: 600; }

/* 原有样式 */
.bar-chart { display: flex; flex-direction: column; gap: 5px; }
.bar-row { display: grid; grid-template-columns: 52px 1fr 38px 42px; gap: 5px; align-items: center; }
.bar-row .label { font-size: 11px; font-weight: 500; color: var(--text-secondary); }
.bar-row .track { height: 14px; background: var(--border-light); border-radius: 3px; overflow: hidden; }
.bar-row .fill { height: 100%; border-radius: 3px; transition: width .3s; }
.bar-row .count { font-size: 11px; color: var(--text-dim); text-align: right; font-family: 'SF Mono', monospace; }
.bar-row .pct { font-size: 10px; color: var(--text-dim); }
.talker-list { display: flex; flex-direction: column; gap: 3px; }
.talker-row { display: grid; grid-template-columns: 28px 1fr auto 50px; gap: 6px; padding: 4px 6px; border-radius: 4px; align-items: center; font-size: 11px; }
.talker-row .geo { font-size: 9px; color: var(--text-dim); background: var(--bg-elevated); padding: 1px 6px; border-radius: 3px; white-space: nowrap; }
.talker-row:hover { background: var(--bg-hover); }
.talker-row .rank { color: var(--text-dim); font-weight: 600; }
.talker-row .ip { color: var(--text-secondary); font-family: 'SF Mono', monospace; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.talker-row .count { color: var(--text-dim); text-align: right; font-family: 'SF Mono', monospace; }
</style>

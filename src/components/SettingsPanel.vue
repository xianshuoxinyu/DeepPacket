<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import { open } from '@tauri-apps/plugin-dialog'
import type { AiConfig } from '../types'

const emit = defineEmits<{ close: [] }>()

const config = ref<AiConfig>({
  provider: 'deepseek',
  api_key: '',
  model: 'deepseek-chat',
  base_url: 'https://api.deepseek.com/v1',
  temperature: 0.1,
  max_tokens: 4096,
  tls_keylog_path: '',
})

const saving = ref(false)
const saved = ref(false)
const error = ref('')

onMounted(async () => {
  try {
    config.value = await invoke<AiConfig>('get_ai_config')
  } catch (_) {}
})

const providers = [
  { value: 'deepseek', label: 'DeepSeek', desc: '国产大模型，性价比高' },
  { value: 'openai', label: 'OpenAI', desc: 'GPT-4o 等模型' },
  { value: 'ollama', label: 'Ollama (本地)', desc: '无需联网，隐私安全' },
  { value: 'custom', label: '自定义', desc: 'OpenAI 兼容 API' },
] as const

function onProviderChange() {
  const p = config.value.provider
  switch (p) {
    case 'deepseek':
      config.value.base_url = 'https://api.deepseek.com/v1'
      config.value.model = 'deepseek-chat'
      break
    case 'openai':
      config.value.base_url = 'https://api.openai.com/v1'
      config.value.model = 'gpt-4o-mini'
      break
    case 'ollama':
      config.value.base_url = 'http://localhost:11434'
      config.value.model = 'llama3'
      break
  }
}

async function save() {
  saving.value = true
  error.value = ''
  try {
    await invoke('set_ai_config', { config: config.value })
    saved.value = true
    setTimeout(() => { saved.value = false }, 2000)
  } catch (e) {
    error.value = String(e)
  }
  saving.value = false
}

async function browseKeylog() {
  try {
    const selected = await open({
      multiple: false,
      filters: [{ name: '密钥日志文件', extensions: ['log', 'keylog', 'txt', '*'] }]
    })
    if (selected) config.value.tls_keylog_path = selected
  } catch (_) {}
}
</script>

<template>
  <div class="settings-overlay" @click.self="emit('close')">
    <div class="settings-window" @keydown.stop @keydown.esc="emit('close')">
      <div class="settings-header">
        <span class="title">⚙ AI 设置</span>
        <span class="close" @click="emit('close')">✕</span>
      </div>
      <div class="settings-body">
        <!-- Provider -->
        <div class="field-group">
          <label class="field-label">AI 模型提供商</label>
          <div class="provider-grid">
            <div v-for="p in providers" :key="p.value"
              class="provider-card" :class="{ active: config.provider === p.value }"
              @click="config.provider = p.value; onProviderChange()">
              <div class="provider-name">{{ p.label }}</div>
              <div class="provider-desc">{{ p.desc }}</div>
            </div>
          </div>
        </div>

        <!-- API Key -->
        <div class="field-group" v-if="config.provider !== 'ollama'">
          <label class="field-label">API Key</label>
          <input v-model="config.api_key" type="password" class="field-input"
            placeholder="sk-..." />
          <div class="field-hint" v-if="config.provider === 'deepseek'">
            获取地址: https://platform.deepseek.com/api_keys（登录后在左侧「API keys」创建）
          </div>
          <div class="field-hint" v-else-if="config.provider === 'openai'">
            获取地址: https://platform.openai.com/api-keys
          </div>
        </div>

        <!-- Base URL -->
        <div class="field-group">
          <label class="field-label">API Base URL</label>
          <input v-model="config.base_url" class="field-input" />
        </div>

        <!-- Model -->
        <div class="field-group">
          <label class="field-label">模型名称</label>
          <input v-model="config.model" class="field-input"
            :placeholder="config.provider === 'ollama' ? 'llama3 / qwen2.5 / mistral' : '模型名称'" />
        </div>

        <!-- Temperature & Max Tokens -->
        <div class="field-row">
          <div class="field-group">
            <label class="field-label">Temperature</label>
            <input v-model.number="config.temperature" type="number" step="0.1" min="0" max="2" class="field-input" />
            <div class="field-hint">输出随机性，范围 0–2。越低越稳定、越贴近抓包数据；流量分析建议 0–0.3。</div>
          </div>
          <div class="field-group">
            <label class="field-label">Max Tokens</label>
            <input v-model.number="config.max_tokens" type="number" step="256" min="256" class="field-input" />
            <div class="field-hint">单次回复的最大长度（不是输入长度）。太小会让报告或 JSON 被截断，建议 2048–4096。</div>
          </div>
        </div>

        <!-- TLS 解密 -->
        <div class="field-group">
          <label class="field-label">🔒 TLS 密钥日志文件 (SSLKEYLOGFILE)</label>
          <div class="file-picker">
            <input v-model="config.tls_keylog_path" class="field-input" placeholder="选择或输入密钥文件路径..." />
            <button class="btn-browse" @click="browseKeylog">浏览...</button>
          </div>
          <div class="field-hint">用于解密 HTTPS/TLS 流量。在浏览器中设置 SSLKEYLOGFILE 环境变量后导出，或从 Wireshark 获取。</div>
        </div>

        <!-- Error / Success -->
        <div v-if="error" class="msg-error">{{ error }}</div>
        <div v-if="saved" class="msg-success">✓ 配置已保存</div>
      </div>
      <div class="settings-footer">
        <button class="btn btn-cancel" @click="emit('close')">取消</button>
        <button class="btn btn-save" :disabled="saving" @click="save">
          {{ saving ? '保存中...' : '保存配置' }}
        </button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.settings-overlay { position: fixed; inset: 0; z-index: 3000; background: rgba(0,0,0,0.5); display: flex; align-items: center; justify-content: center; }
.settings-window { width: 560px; max-width: 90vw; max-height: 80vh; display: flex; flex-direction: column; background: var(--bg-surface); border: 1px solid var(--border); border-radius: 8px; box-shadow: var(--shadow-lg); overflow: hidden; }
.settings-header { display: flex; justify-content: space-between; align-items: center; padding: 12px 16px; border-bottom: 1px solid var(--border); flex-shrink: 0; }
.settings-header .title { font-size: 14px; font-weight: 600; color: var(--text); }
.settings-header .close { width: 24px; height: 24px; display: flex; align-items: center; justify-content: center; border-radius: 4px; cursor: pointer; font-size: 14px; color: var(--text-dim); }
.settings-header .close:hover { background: var(--bg-hover); color: var(--text); }

.settings-body { flex: 1; overflow-y: auto; padding: 16px; display: flex; flex-direction: column; gap: 16px; }

.field-group { display: flex; flex-direction: column; gap: 4px; }
.field-row { display: flex; gap: 12px; }
.field-row .field-group { flex: 1; }
.field-label { font-size: 11px; font-weight: 600; color: var(--text-dim); letter-spacing: 0.2px; }
.field-input { padding: 6px 10px; height: 32px; background: var(--bg); border: 1px solid var(--border); border-radius: 5px; color: var(--text); font-size: 13px; outline: none; font-family: inherit; }
.field-input:focus { border-color: var(--accent); }
.field-input::placeholder { color: var(--text-dim); }
.field-hint { font-size: 10px; color: var(--text-dim); margin-top: 2px; }

.provider-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 6px; }
.provider-card { padding: 10px; border: 1px solid var(--border); border-radius: 6px; cursor: pointer; transition: all .12s; }
.provider-card:hover { border-color: var(--text-dim); }
.provider-card.active { border-color: var(--accent); background: var(--accent-bg); }
.provider-card .provider-name { font-size: 12px; font-weight: 600; color: var(--text); }
.provider-card .provider-desc { font-size: 10px; color: var(--text-dim); margin-top: 2px; }

.settings-footer { display: flex; justify-content: flex-end; gap: 8px; padding: 12px 16px; border-top: 1px solid var(--border); flex-shrink: 0; }
.btn { padding: 6px 16px; height: 32px; border: 1px solid var(--border); border-radius: 5px; font-size: 12px; font-weight: 500; cursor: pointer; transition: all .12s; font-family: inherit; background: var(--bg); color: var(--text-secondary); }
.btn:hover { border-color: var(--text-dim); color: var(--text); }
.btn-cancel { background: var(--bg); color: var(--text-secondary); }
.btn-save { background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; }
.btn-save:hover { opacity: 0.9; color: #fff; }
.btn-save:disabled { opacity: 0.5; cursor: not-allowed; }

.msg-error { font-size: 11px; color: var(--red); padding: 6px 10px; background: var(--red-bg); border-radius: 4px; }
.msg-success { font-size: 11px; color: var(--green); padding: 6px 10px; background: var(--green-bg); border-radius: 4px; }

.file-picker { display: flex; gap: 6px; }
.file-picker .field-input { flex: 1; cursor: pointer; }
.btn-browse { padding: 0 12px; height: 32px; border: 1px solid var(--border); border-radius: 5px; background: var(--bg); color: var(--text-secondary); font-size: 12px; cursor: pointer; font-family: inherit; white-space: nowrap; }
.btn-browse:hover { border-color: var(--text-dim); color: var(--text); }
</style>

import { reactive } from 'vue'

export type NoticeType = 'info' | 'success' | 'error'

export interface Notice {
  id: number
  type: NoticeType
  text: string
}

export const notices = reactive<Notice[]>([])
let seq = 0

export function notify(type: NoticeType, text: string, ms = 4000) {
  const id = ++seq
  notices.push({ id, type, text })
  window.setTimeout(() => {
    const i = notices.findIndex(n => n.id === id)
    if (i >= 0) notices.splice(i, 1)
  }, ms)
}

export function notifyError(e: unknown, prefix = '操作失败') {
  const msg = typeof e === 'string' ? e : (e instanceof Error ? e.message : String(e))
  notify('error', `${prefix}: ${msg}`, 6000)
}

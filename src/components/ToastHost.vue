<script setup lang="ts">
import { notices } from '../notice'
</script>

<template>
  <Teleport to="body">
    <div class="toast-host">
      <div v-for="n in notices" :key="n.id" class="toast" :class="'toast-' + n.type">{{ n.text }}</div>
    </div>
  </Teleport>
</template>

<style scoped>
.toast-host {
  position: fixed;
  top: 48px;
  left: 50%;
  transform: translateX(-50%);
  z-index: 9999;
  display: flex;
  flex-direction: column;
  gap: 6px;
  pointer-events: none;
  max-width: 70vw;
}
.toast {
  padding: 8px 14px;
  border-radius: 6px;
  font-size: 12px;
  line-height: 1.5;
  color: var(--text);
  background: var(--bg-elevated);
  border: 1px solid var(--border);
  box-shadow: 0 6px 24px rgba(0, 0, 0, 0.35);
  animation: toast-in 140ms ease both;
  word-break: break-word;
}
.toast-error { border-color: var(--red); color: var(--red); background: var(--red-bg, rgba(229, 72, 77, 0.12)); }
.toast-success { border-color: var(--green); color: var(--green); background: var(--green-bg, rgba(48, 164, 108, 0.12)); }
.toast-info { border-color: var(--accent); color: var(--accent); }
@keyframes toast-in {
  from { opacity: 0; transform: translateY(-4px); }
  to { opacity: 1; transform: translateY(0); }
}
</style>

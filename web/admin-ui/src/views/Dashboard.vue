<template>
  <Layout>
    <div class="p-6">
      <div class="flex items-center justify-between mb-6">
        <h2 class="text-xl font-semibold text-gray-800">{{ $t('dashboard.title') }}</h2>
        <div v-if="stats.window_scope" class="text-xs text-gray-500 flex items-center gap-3">
          <span class="px-2 py-0.5 rounded bg-gray-100 font-mono">
            scope={{ stats.window_scope }}
          </span>
          <span v-if="stats.total_requests_live !== undefined" class="font-mono">
            live={{ stats.total_requests_live }}
          </span>
        </div>
      </div>

      <!-- Stats cards (all sourced from the same reconciled window so total == allowed + blocked) -->
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        <StatCard :label="$t('dashboard.totalRequests')" :value="stats.total_requests ?? '-'" color="blue" />
        <StatCard :label="$t('dashboard.blockedRequests')" :value="stats.total_blocked ?? '-'" color="red" />
        <StatCard :label="$t('dashboard.allowedRequests')" :value="stats.total_allowed ?? '-'" color="green" />
        <StatCard :label="$t('dashboard.activeHosts')" :value="stats.hosts_count ?? '-'" color="purple" />
      </div>

      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <!-- Top IPs -->
        <div class="bg-white rounded-xl shadow-sm p-4">
          <h3 class="text-sm font-semibold text-gray-700 mb-3">{{ $t('dashboard.topIPs') }}</h3>
          <div v-if="stats.top_ips?.length" class="space-y-2">
            <div
              v-for="item in stats.top_ips"
              :key="item.key"
              class="flex items-center justify-between text-sm"
            >
              <span class="font-mono text-gray-700">{{ item.key }}</span>
              <span class="bg-red-100 text-red-700 px-2 py-0.5 rounded text-xs font-medium">{{ item.count }}</span>
            </div>
          </div>
          <p v-else class="text-sm text-gray-400">{{ $t('common.noData') }}</p>
        </div>

        <!-- Top Rules -->
        <div class="bg-white rounded-xl shadow-sm p-4">
          <h3 class="text-sm font-semibold text-gray-700 mb-3">{{ $t('dashboard.topRules') }}</h3>
          <div v-if="stats.top_rules?.length" class="space-y-2">
            <div
              v-for="item in stats.top_rules"
              :key="item.key"
              class="flex items-center justify-between text-sm"
            >
              <span class="text-gray-700">{{ item.key }}</span>
              <span class="bg-orange-100 text-orange-700 px-2 py-0.5 rounded text-xs font-medium">{{ item.count }}</span>
            </div>
          </div>
          <p v-else class="text-sm text-gray-400">{{ $t('common.noData') }}</p>
        </div>
      </div>

      <!-- Live Events -->
      <div class="bg-white rounded-xl shadow-sm p-4 mt-6">
        <div class="flex items-center justify-between mb-3">
          <h3 class="text-sm font-semibold text-gray-700">{{ $t('dashboard.liveEvents') }}</h3>
          <span :class="wsConnected ? 'text-green-600' : 'text-gray-400'" class="text-xs font-medium">
            {{ wsConnected ? $t('dashboard.live') : $t('dashboard.disconnected') }}
          </span>
        </div>
        <div class="space-y-1 max-h-64 overflow-y-auto">
          <div
            v-for="(ev, i) in liveEvents"
            :key="i"
            class="text-xs font-mono text-gray-600 bg-gray-50 rounded px-2 py-1"
          >
            {{ JSON.stringify(ev) }}
          </div>
          <p v-if="!liveEvents.length" class="text-xs text-gray-400">{{ $t('dashboard.waitingEvents') }}</p>
        </div>
      </div>
    </div>
  </Layout>
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted } from 'vue'
import { statsApi } from '../api'
import { useAuthStore } from '../stores/auth'
import Layout from '../components/Layout.vue'
import StatCard from '../components/StatCard.vue'

const auth = useAuthStore()
const stats = ref<any>({})
const liveEvents = ref<any[]>([])
const wsConnected = ref(false)

let ws: WebSocket | null = null
let reconnectTimer: ReturnType<typeof setTimeout> | null = null
let statsTimer: ReturnType<typeof setInterval> | null = null
let disposed = false
let reconnectFailures = 0

async function loadStats() {
  if (disposed) return
  try {
    const resp = await statsApi.overview()
    if (!disposed) {
      stats.value = resp.data.data
    }
  } catch (_) {}
}

function connectWs() {
  if (disposed || !auth.isLoggedIn || !auth.can('system_read')) return
  const token = auth.accessToken
  if (!token) return
  const proto = location.protocol === 'https:' ? 'wss' : 'ws'
  const host = location.host
  const sock = new WebSocket(`${proto}://${host}/ws/events?token=${encodeURIComponent(token)}`)
  ws = sock
  sock.onopen = () => {
    if (disposed) {
      sock.close()
      return
    }
    reconnectFailures = 0
    wsConnected.value = true
  }
  sock.onclose = (ev) => {
    wsConnected.value = false
    if (disposed) return
    // Do not retry on explicit auth/policy denials or repeated immediate disconnects.
    if (ev.code === 1008 || ev.code === 4001 || ev.code === 4003) return
    reconnectFailures += 1
    if (reconnectFailures > 5) return
    const delayMs = Math.min(30000, 3000 * reconnectFailures)
    reconnectTimer = setTimeout(connectWs, delayMs)
  }
  sock.onmessage = (e) => {
    if (disposed) return
    try {
      const data = JSON.parse(e.data)
      liveEvents.value.unshift(data)
      if (liveEvents.value.length > 50) liveEvents.value.pop()
    } catch (_) {}
  }
}

onMounted(() => {
  disposed = false
  loadStats()
  connectWs()
  statsTimer = setInterval(loadStats, 30000)
})

onUnmounted(() => {
  disposed = true
  if (statsTimer) clearInterval(statsTimer)
  if (reconnectTimer) clearTimeout(reconnectTimer)
  ws?.close()
  ws = null
})
</script>

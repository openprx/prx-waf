<template>
  <Layout>
    <div class="p-6 space-y-6">
      <div class="flex items-center justify-between">
        <h2 class="text-xl font-semibold text-gray-800">{{ $t('nav.clusterQuotas') }}</h2>
        <div class="flex gap-2">
          <button v-if="auth.can('system_admin')" @click="reconcile" :disabled="busy" class="btn-primary text-sm">Reconcile Outbox</button>
          <button @click="load" class="btn-secondary text-sm">{{ $t('common.refresh') }}</button>
        </div>
      </div>

      <div v-if="disabled" class="bg-yellow-50 border border-yellow-200 rounded-lg p-4 flex items-center gap-3">
        <span class="text-yellow-800 text-sm">{{ $t('cluster.clusterDisabled') }}</span>
      </div>

      <template v-else>
        <div v-if="notice" role="status" class="text-sm text-green-700 bg-green-50 rounded p-3">{{ notice }}</div>
        <div v-if="error" role="alert" class="text-sm text-red-700 bg-red-50 rounded p-3">{{ error }}</div>

        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div class="bg-white rounded-xl shadow-sm p-4">
            <h3 class="text-sm font-semibold text-gray-700 mb-2">Active Cluster Leader</h3>
            <pre class="text-xs bg-gray-50 rounded p-3 overflow-x-auto">{{ JSON.stringify(leader, null, 2) }}</pre>
          </div>
          <div class="bg-white rounded-xl shadow-sm p-4">
            <h3 class="text-sm font-semibold text-gray-700 mb-2">Publish Outbox</h3>
            <p class="text-xs text-gray-600 mb-2">Stalled items: <strong>{{ outbox.stalled ?? 0 }}</strong></p>
            <div v-if="outbox.entries?.length" class="space-y-1 max-h-48 overflow-y-auto">
              <div v-for="e in outbox.entries" :key="e.id" class="text-xs font-mono bg-gray-50 rounded px-2 py-1">
                #{{ e.id }} {{ e.policy_kind }} v{{ e.version }} [{{ e.status }}] attempts={{ e.attempts }}
              </div>
            </div>
            <p v-else class="text-xs text-gray-400">{{ $t('common.noData') }}</p>
          </div>
        </div>

        <div class="bg-white rounded-xl shadow-sm p-4">
          <h3 class="text-sm font-semibold text-gray-700 mb-3">Cluster Quota Buckets</h3>
          <div v-if="quotas.buckets?.length" class="space-y-2">
            <div v-for="b in quotas.buckets" :key="b.bucket_key" class="text-xs font-mono bg-gray-50 rounded px-3 py-2 flex justify-between">
              <span>{{ b.bucket_key }}</span>
              <span>used={{ b.used }} / limit={{ b.limit }} (remaining={{ b.remaining }})</span>
            </div>
          </div>
          <p v-else class="text-sm text-gray-400">{{ $t('common.noData') }}</p>
        </div>
      </template>
    </div>
  </Layout>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import Layout from '../components/Layout.vue'
import { clusterApi } from '../api'
import { useAuthStore } from '../stores/auth'

const auth = useAuthStore()
const disabled = ref(false)
const leader = ref<any>({})
const quotas = ref<any>({})
const outbox = ref<any>({ stalled: 0, entries: [] })
const busy = ref(false)
const notice = ref('')
const error = ref('')

async function load() {
  error.value = ''
  disabled.value = false
  if (!auth.hydrated) {
    await auth.fetchMe()
  }
  if (!auth.clusterEnabled) {
    disabled.value = true
    return
  }
  try {
    const [l, q, o] = await Promise.all([
      clusterApi.leader().catch(() => ({ data: { data: {} } })),
      clusterApi.quotas().catch(() => ({ data: { data: {} } })),
      clusterApi.outbox().catch(() => ({ data: { data: { stalled: 0, entries: [] } } })),
    ])
    leader.value = l.data?.data ?? {}
    quotas.value = q.data?.data ?? {}
    outbox.value = o.data?.data ?? { stalled: 0, entries: [] }
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Failed to load cluster quotas'
  }
}

async function reconcile() {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    const resp = await clusterApi.reconcile()
    const d = resp.data?.data ?? {}
    notice.value = `Reconciled outbox (published=${d.outbox_published ?? 0}, failed=${d.outbox_failed ?? 0})`
    await load()
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Reconcile failed'
  } finally {
    busy.value = false
  }
}

onMounted(load)
</script>

<template>
  <Layout>
    <div class="p-6">
      <div class="flex items-center justify-between mb-2">
        <h2 class="text-2xl font-bold text-gray-800">{{ $t('configDrift.title') }}</h2>
        <button
          @click="load"
          class="flex items-center gap-2 px-3 py-2 text-sm bg-gray-100 hover:bg-gray-200 rounded-lg transition-colors"
        >
          <RefreshCw :size="14" />{{ $t('common.refresh') }}
        </button>
      </div>
      <p class="text-sm text-gray-500 mb-6">{{ $t('configDrift.subtitle') }}</p>

      <div v-if="loading" class="text-gray-500 text-sm">{{ $t('common.loading') }}</div>

      <div v-else-if="error" class="bg-red-50 border border-red-200 rounded-lg p-4 text-sm text-red-800">
        {{ $t('configDrift.loadFailed') }}: {{ error }}
      </div>

      <div
        v-else-if="!drift || !drift.revision"
        class="bg-gray-50 border border-gray-200 rounded-lg p-4 text-sm text-gray-700"
      >
        {{ $t('configDrift.noRevision') }}
      </div>

      <template v-else>
        <!-- Revision in force -->
        <div class="bg-white rounded-lg shadow p-4 mb-4">
          <h3 class="text-sm font-semibold text-gray-700 mb-3">{{ $t('configDrift.revision') }} #{{ drift.revision.id }}</h3>
          <dl class="grid grid-cols-2 md:grid-cols-3 gap-x-6 gap-y-2 text-sm">
            <div>
              <dt class="text-xs text-gray-500">{{ $t('configDrift.name') }}</dt>
              <dd class="text-gray-800">{{ drift.revision.name || '—' }}</dd>
            </div>
            <div>
              <dt class="text-xs text-gray-500">{{ $t('configDrift.gitRevision') }}</dt>
              <dd class="font-mono text-xs text-gray-800">{{ drift.revision.revision || '—' }}</dd>
            </div>
            <div>
              <dt class="text-xs text-gray-500">{{ $t('configDrift.digest') }}</dt>
              <dd class="font-mono text-xs text-gray-800" :title="drift.revision.sha256">{{ drift.revision.sha256.slice(0, 16) }}</dd>
            </div>
            <div>
              <dt class="text-xs text-gray-500">{{ $t('configDrift.appliedBy') }}</dt>
              <dd class="text-gray-800">{{ drift.revision.applied_by }}</dd>
            </div>
            <div>
              <dt class="text-xs text-gray-500">{{ $t('configDrift.appliedAt') }}</dt>
              <dd class="text-gray-800">{{ formatTime(drift.revision.created_at) }}</dd>
            </div>
            <div>
              <dt class="text-xs text-gray-500">{{ $t('configDrift.prune') }}</dt>
              <dd class="text-gray-800">{{ drift.revision.prune ? $t('configDrift.yes') : $t('configDrift.no') }}</dd>
            </div>
          </dl>
        </div>

        <!-- Verdict -->
        <div
          v-if="drift.in_sync"
          class="bg-green-50 border border-green-200 rounded-lg p-4 mb-4 flex items-center gap-3"
          role="status"
        >
          <CheckCircle2 :size="18" class="text-green-600 flex-shrink-0" />
          <span class="text-green-800 text-sm">{{ $t('configDrift.inSync') }}</span>
        </div>
        <div
          v-else
          class="bg-orange-50 border border-orange-200 rounded-lg p-4 mb-4"
          role="alert"
        >
          <div class="flex items-center gap-3">
            <AlertTriangle :size="18" class="text-orange-500 flex-shrink-0" />
            <span class="text-orange-800 text-sm font-medium">{{ $t('configDrift.drifted', { n: changes.length }) }}</span>
          </div>
          <p class="text-orange-700 text-xs mt-2">{{ $t('configDrift.howToFix') }}</p>
        </div>

        <!-- Conflicts -->
        <div v-if="conflicts.length" class="bg-red-50 border border-red-200 rounded-lg p-4 mb-4 text-sm text-red-800">
          <p class="font-medium mb-1">{{ $t('configDrift.conflicts') }}</p>
          <ul class="list-disc ps-5 font-mono text-xs">
            <li v-for="c in conflicts" :key="c">{{ c }}</li>
          </ul>
        </div>

        <!-- Drifted objects -->
        <div v-if="changes.length" class="bg-white rounded-lg shadow overflow-hidden mb-6">
          <table class="w-full text-sm">
            <thead class="bg-gray-50 text-xs text-gray-500 uppercase tracking-wider">
              <tr>
                <th class="px-6 py-3 text-start">{{ $t('configDrift.kind') }}</th>
                <th class="px-6 py-3 text-start">{{ $t('configDrift.key') }}</th>
                <th class="px-6 py-3 text-start">{{ $t('configDrift.status') }}</th>
                <th class="px-6 py-3 text-start">{{ $t('configDrift.fields') }}</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-100">
              <tr v-for="c in changes" :key="c.kind + '|' + c.key" class="hover:bg-gray-50">
                <td class="px-6 py-3">{{ kindLabel(c.kind) }}</td>
                <td class="px-6 py-3 font-mono text-xs break-all">{{ c.key }}</td>
                <td class="px-6 py-3">
                  <span :class="statusClass(c.op)" class="text-xs font-medium px-2 py-0.5 rounded">{{ statusLabel(c.op) }}</span>
                </td>
                <td class="px-6 py-3 font-mono text-xs text-gray-600">{{ (c.fields || []).join(', ') || '—' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>

      <!-- History -->
      <div v-if="!loading && revisions.length" class="bg-white rounded-lg shadow overflow-hidden">
        <h3 class="text-sm font-semibold text-gray-700 px-6 pt-4 pb-2">{{ $t('configDrift.history') }}</h3>
        <table class="w-full text-sm">
          <thead class="bg-gray-50 text-xs text-gray-500 uppercase tracking-wider">
            <tr>
              <th class="px-6 py-2 text-start">#</th>
              <th class="px-6 py-2 text-start">{{ $t('configDrift.name') }}</th>
              <th class="px-6 py-2 text-start">{{ $t('configDrift.gitRevision') }}</th>
              <th class="px-6 py-2 text-start">{{ $t('configDrift.appliedBy') }}</th>
              <th class="px-6 py-2 text-start">{{ $t('configDrift.appliedAt') }}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100">
            <tr v-for="r in revisions" :key="r.id">
              <td class="px-6 py-2 font-mono text-xs">{{ r.id }}</td>
              <td class="px-6 py-2">{{ r.name || '—' }}</td>
              <td class="px-6 py-2 font-mono text-xs">{{ r.revision || '—' }}</td>
              <td class="px-6 py-2">{{ r.applied_by }}</td>
              <td class="px-6 py-2 text-xs">{{ formatTime(r.created_at) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </Layout>
</template>

<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { AlertTriangle, CheckCircle2, RefreshCw } from 'lucide-vue-next'
import Layout from '../components/Layout.vue'
import { configApi, type ConfigDriftReport, type ConfigRevision } from '../api/index'

const { t, locale } = useI18n()

const loading = ref(true)
const error = ref('')
const drift = ref<ConfigDriftReport | null>(null)
const revisions = ref<ConfigRevision[]>([])

const changes = computed(() => drift.value?.plan?.changes ?? [])
const conflicts = computed(() => drift.value?.plan?.conflicts ?? [])

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [d, r] = await Promise.all([configApi.drift(), configApi.revisions()])
    drift.value = d.data.data
    revisions.value = r.data.data ?? []
  } catch (e: any) {
    error.value = e.response?.data?.error ?? e.message ?? String(e)
  } finally {
    loading.value = false
  }
}

function kindLabel(kind: string): string {
  const key = `configDrift.kinds.${kind}`
  const label = t(key)
  return label === key ? kind : label
}

function statusLabel(op: string): string {
  if (op === 'create') return t('configDrift.statusCreate')
  if (op === 'update') return t('configDrift.statusUpdate')
  return t('configDrift.statusDelete')
}

function statusClass(op: string): string {
  if (op === 'create') return 'bg-blue-100 text-blue-700'
  if (op === 'update') return 'bg-orange-100 text-orange-700'
  return 'bg-gray-100 text-gray-700'
}

function formatTime(value: string): string {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString(locale.value)
}

onMounted(load)
</script>

<template>
  <Layout>
    <div class="p-6 space-y-5">
      <div>
        <h2 class="text-xl font-semibold text-gray-800 mb-2">{{ $t('tuning.title') }}</h2>
        <p class="text-sm text-gray-600">{{ $t('tuning.intro') }}</p>
      </div>

      <div v-if="error" class="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700" role="alert">
        {{ error }}
      </div>
      <div v-if="notice" class="rounded-lg border border-green-200 bg-green-50 px-4 py-3 text-sm text-green-800" role="status">
        {{ notice }}
      </div>

      <div class="flex flex-wrap items-end gap-3">
        <label class="text-sm text-gray-600">
          <span class="block mb-1">{{ $t('tuning.site') }}</span>
          <input v-model="site" @change="load(1)" :placeholder="$t('tuning.allSites')" class="input w-48" />
        </label>
        <label class="text-sm text-gray-600">
          <span class="block mb-1">{{ $t('tuning.status') }}</span>
          <select v-model="status" @change="load(1)" class="input w-40">
            <option value="">{{ $t('tuning.allStatuses') }}</option>
            <option v-for="s in statuses" :key="s" :value="s">{{ $t(`tuning.status_${s}`) }}</option>
          </select>
        </label>
        <button @click="load(page)" class="btn-secondary">{{ $t('common.refresh') }}</button>
        <button @click="generate" :disabled="busy" class="btn-primary">{{ $t('tuning.generate') }}</button>
      </div>
      <p v-if="config" class="text-xs text-gray-500">
        {{ config.enabled ? $t('tuning.scheduled', { m: config.interval_mins, h: config.window_hours }) : $t('tuning.notScheduled', { h: config.window_hours }) }}
        <span v-if="config.advisor"> {{ $t('tuning.advisorOn') }}</span>
      </p>

      <div v-for="s in suggestions" :key="s.id" class="bg-white rounded-xl shadow-sm p-4 space-y-3 text-sm">
        <div class="flex flex-wrap items-start gap-2">
          <span :class="statusClass(s.status)" class="text-xs px-2 py-0.5 rounded">{{ $t(`tuning.status_${s.status}`) }}</span>
          <span class="text-xs px-2 py-0.5 rounded bg-gray-100 text-gray-700">{{ $t(`tuning.kind_${s.kind}`) }}</span>
          <span class="font-mono text-xs text-gray-500">{{ s.host_code }}</span>
          <span class="ml-auto text-xs text-gray-400">{{ fmtTime(s.updated_at) }}</span>
        </div>
        <div class="font-medium text-gray-800">{{ s.title }}</div>

        <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <div class="text-xs font-semibold text-gray-600 mb-1">{{ $t('tuning.evidence') }}</div>
            <ul class="text-xs text-gray-700 space-y-0.5">
              <li v-if="s.evidence.window">{{ $t('tuning.window', { from: fmtTime(s.evidence.window.from), to: fmtTime(s.evidence.window.to) }) }}</li>
              <li v-if="s.evidence.basis">{{ $t(`tuning.basis_${s.evidence.basis}`) }}</li>
              <li v-if="s.evidence.hits !== undefined">{{ $t('tuning.hits', { n: s.evidence.hits, b: s.evidence.blocked ?? 0 }) }}</li>
              <li v-if="s.evidence.clients !== undefined">{{ $t('tuning.clients', { n: s.evidence.clients, o: s.evidence.clients_with_other_rules ?? 0 }) }}</li>
              <li v-if="s.evidence.labels">{{ $t('tuning.labels', { fp: s.evidence.labels.false_positive, tp: s.evidence.labels.true_positive }) }}</li>
              <li v-if="s.evidence.days !== undefined">{{ $t('tuning.endpointSeen', { n: s.evidence.hits, d: s.evidence.days, v: s.evidence.violations }) }}</li>
            </ul>
            <div v-if="s.evidence.top_paths?.length" class="mt-2">
              <div class="text-xs text-gray-500">{{ $t('tuning.topPaths') }}</div>
              <ul class="text-xs font-mono text-gray-600">
                <li v-for="p in s.evidence.top_paths" :key="p.path">{{ p.path }} · {{ p.hits }}<span v-if="p.false_positive"> · FP {{ p.false_positive }}</span></li>
              </ul>
            </div>
            <div v-if="s.evidence.sample_event_ids?.length" class="mt-2 text-xs text-gray-500">
              {{ $t('tuning.samples') }}
              <span class="font-mono break-all">{{ s.evidence.sample_event_ids.slice(0, 5).join(', ') }}</span>
            </div>
          </div>
          <div>
            <div class="text-xs font-semibold text-gray-600 mb-1">{{ $t('tuning.impact') }}</div>
            <ul class="text-xs text-gray-700 space-y-0.5">
              <li v-if="s.impact.blocks_avoided_at_most !== undefined">{{ $t('tuning.blocksAvoided', { n: s.impact.blocks_avoided_at_most }) }}</li>
              <li v-if="s.impact.events_excluded !== undefined">{{ $t('tuning.eventsExcluded', { n: s.impact.events_excluded, b: s.impact.blocks_excluded }) }}</li>
              <li v-if="s.impact.unknown_endpoint_violations !== undefined">{{ $t('tuning.violationsGone', { n: s.impact.unknown_endpoint_violations }) }}</li>
            </ul>
            <p class="text-xs text-gray-500 mt-1">{{ s.impact.effect }}</p>
          </div>
          <div>
            <div class="text-xs font-semibold text-gray-600 mb-1">{{ $t('tuning.change') }}</div>
            <pre class="text-xs bg-gray-50 rounded p-2 overflow-auto max-h-40">{{ JSON.stringify(s.change, null, 2) }}</pre>
          </div>
        </div>

        <div v-if="s.advisor_note" class="text-xs bg-blue-50 text-blue-900 rounded px-3 py-2 whitespace-pre-line">
          <span class="font-semibold">{{ $t('tuning.advisorNote') }}</span> {{ s.advisor_note }}
        </div>
        <p v-if="s.decided_by" class="text-xs text-gray-500">
          {{ $t('tuning.decided', { by: s.decided_by, at: s.decided_at ? fmtTime(s.decided_at) : '—' }) }}<span v-if="s.reason">: {{ s.reason }}</span>
        </p>

        <div v-if="s.status === 'open' || s.status === 'applied'" class="flex flex-wrap items-end gap-2">
          <input v-model="reasons[s.id]" maxlength="1000" class="input flex-1 min-w-[16rem]" :placeholder="$t(s.status === 'applied' ? 'tuning.revertReason' : 'tuning.reasonPlaceholder')" :aria-label="$t('tuning.reason')" />
          <template v-if="s.status === 'open'">
            <button class="btn-primary" :disabled="busy" @click="decide(s, 'apply')">{{ $t('tuning.apply') }}</button>
            <button class="btn-secondary" :disabled="busy" @click="decide(s, 'dismiss')">{{ $t('tuning.dismiss') }}</button>
          </template>
          <button v-else class="btn-secondary" :disabled="busy" @click="decide(s, 'revert')">{{ $t('tuning.revert') }}</button>
        </div>
      </div>
      <p v-if="!suggestions.length" class="text-center text-gray-400 py-6">{{ $t('tuning.none') }}</p>

      <div class="flex items-center justify-between text-sm text-gray-500">
        <span>{{ $t('common.total') }}: {{ total }}</span>
        <div class="flex gap-2 items-center">
          <button @click="load(page - 1)" :disabled="page <= 1" class="btn-secondary text-xs">{{ $t('common.prev') }}</button>
          <span>{{ page }}</span>
          <button @click="load(page + 1)" :disabled="page * pageSize >= total" class="btn-secondary text-xs">{{ $t('common.next') }}</button>
        </div>
      </div>
    </div>
  </Layout>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import { tuningApi, type TuningStatus, type TuningSuggestion } from '../api'

const { t } = useI18n()

const pageSize = 20
const statuses: TuningStatus[] = ['open', 'applied', 'dismissed', 'reverted']
const suggestions = ref<TuningSuggestion[]>([])
const total = ref(0)
const page = ref(1)
const site = ref('')
const status = ref<string>('open')
const reasons = ref<Record<string, string>>({})
const config = ref<{ enabled: boolean; interval_mins: number; window_hours: number; advisor: boolean } | null>(null)
const error = ref('')
const notice = ref('')
const busy = ref(false)

function apiError(e: any): string {
  return e?.response?.data?.error || e?.message || t('tuning.requestFailed')
}

function fmtTime(ts: string): string {
  return new Date(ts).toLocaleString()
}

function statusClass(s: string): string {
  switch (s) {
    case 'open':
      return 'bg-amber-100 text-amber-800'
    case 'applied':
      return 'bg-green-100 text-green-700'
    case 'reverted':
      return 'bg-purple-100 text-purple-700'
    default:
      return 'bg-gray-100 text-gray-600'
  }
}

async function load(p = page.value) {
  if (p < 1) return
  error.value = ''
  try {
    const r = await tuningApi.list({
      host_code: site.value.trim() || undefined,
      status: status.value || undefined,
      page: p,
      page_size: pageSize,
    })
    suggestions.value = r.data.data
    total.value = r.data.total
    config.value = r.data.config
    page.value = p
  } catch (e) {
    error.value = apiError(e)
  }
}

async function generate() {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    const r = await tuningApi.generate(site.value.trim() || null)
    const d = r.data.data
    notice.value = t('tuning.generated', { c: d.created, r: d.refreshed, s: d.settled })
    await load(1)
  } catch (e) {
    error.value = apiError(e)
  } finally {
    busy.value = false
  }
}

async function decide(s: TuningSuggestion, action: 'apply' | 'dismiss' | 'revert') {
  const reason = (reasons.value[s.id] ?? '').trim()
  if (action === 'revert' && !reason) {
    error.value = t('tuning.needsReason')
    return
  }
  if (!window.confirm(t(`tuning.confirm_${action}`))) return
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    const r = await tuningApi[action](s.id, reason)
    if (r.status === 202) {
      notice.value = t('tuning.awaitingApproval')
    } else {
      notice.value = t(`tuning.done_${action}`)
      reasons.value[s.id] = ''
      await load(page.value)
    }
  } catch (e) {
    error.value = apiError(e)
  } finally {
    busy.value = false
  }
}

onMounted(() => load(1))
</script>

<style scoped>
.input { @apply border border-gray-300 rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500; }
.btn-primary { @apply bg-blue-600 text-white px-4 py-2 rounded-md text-sm font-medium hover:bg-blue-700 disabled:opacity-50; }
.btn-secondary { @apply bg-white text-gray-700 border border-gray-300 px-4 py-2 rounded-md text-sm font-medium hover:bg-gray-50 disabled:opacity-50; }
</style>

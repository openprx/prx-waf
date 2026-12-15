<template>
  <Layout>
    <div class="p-6 space-y-5">
      <div>
        <h2 class="text-xl font-semibold text-gray-800 mb-2">{{ $t('semanticTuning.title') }}</h2>
        <p class="text-sm text-gray-600">{{ $t('semanticTuning.intro') }}</p>
      </div>

      <div v-if="error" class="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700" role="alert">
        {{ error }}
      </div>
      <div v-if="notice" class="rounded-lg border border-green-200 bg-green-50 px-4 py-3 text-sm text-green-800" role="status">
        {{ notice }}
      </div>

      <!-- Controls -->
      <div class="flex flex-wrap items-end gap-3">
        <label class="text-sm text-gray-600">
          <span class="block mb-1">{{ $t('semanticTuning.site') }}</span>
          <select v-model="site" @change="reloadData" class="input w-56">
            <option value="">{{ $t('semanticTuning.allSites') }}</option>
            <option v-for="s in policy?.sites ?? []" :key="s.code" :value="s.code">{{ s.host }} ({{ s.code }})</option>
          </select>
        </label>
        <label class="text-sm text-gray-600">
          <span class="block mb-1">{{ $t('semanticTuning.window') }}</span>
          <select v-model.number="hours" @change="reloadData" class="input w-40">
            <option :value="24">{{ $t('semanticTuning.last24h') }}</option>
            <option :value="168">{{ $t('semanticTuning.last7d') }}</option>
            <option :value="720">{{ $t('semanticTuning.last30d') }}</option>
          </select>
        </label>
        <button @click="reloadAll" class="btn-secondary">{{ $t('common.refresh') }}</button>
      </div>

      <!-- Lane posture -->
      <div v-if="policy" class="bg-white rounded-xl shadow-sm p-4 text-sm grid grid-cols-1 md:grid-cols-4 gap-3">
        <div>
          <div class="text-gray-500 text-xs">{{ $t('semanticTuning.lane') }}</div>
          <div class="font-medium">{{ policy.lane.enabled ? $t('semanticTuning.laneOn') : $t('semanticTuning.laneOff') }}</div>
        </div>
        <div>
          <div class="text-gray-500 text-xs">{{ $t('semanticTuning.configMode') }}</div>
          <div class="font-medium">{{ modeLabel(policy.lane.enforcement_mode) }} · {{ percent(policy.lane.rollout_bps) }}</div>
        </div>
        <div>
          <div class="text-gray-500 text-xs">{{ $t('semanticTuning.version') }}</div>
          <div class="font-medium">v{{ policy.version }} <span v-if="policy.applied_version !== policy.version" class="text-amber-700">({{ $t('semanticTuning.appliedVersion', { v: policy.applied_version }) }})</span></div>
        </div>
        <div>
          <div class="text-gray-500 text-xs">{{ $t('semanticTuning.entries') }}</div>
          <div class="font-medium">{{ policy.entries.length }}</div>
        </div>
        <p v-if="!policy.lane.enabled || policy.lane.enforcement_mode === 'off'" class="md:col-span-4 text-amber-800 bg-amber-50 rounded px-3 py-2">
          {{ $t('semanticTuning.laneNotRunning') }}
        </p>
      </div>

      <!-- Summary -->
      <section class="bg-white rounded-xl shadow-sm overflow-hidden">
        <h3 class="px-4 pt-4 text-sm font-semibold text-gray-700">{{ $t('semanticTuning.summaryTitle') }}</h3>
        <table class="w-full text-sm mt-2">
          <thead class="bg-gray-50 border-b">
            <tr>
              <th class="th">{{ $t('semanticTuning.site') }}</th>
              <th class="th">{{ $t('semanticTuning.family') }}</th>
              <th class="th text-end">{{ $t('semanticTuning.hits') }}</th>
              <th class="th text-end">{{ $t('semanticTuning.recommendedBlock') }}</th>
              <th class="th text-end">{{ $t('semanticTuning.shadow') }}</th>
              <th class="th text-end">{{ $t('semanticTuning.enforced') }}</th>
              <th class="th text-end">{{ $t('semanticTuning.truePositive') }}</th>
              <th class="th text-end">{{ $t('semanticTuning.falsePositive') }}</th>
              <th class="th text-end">{{ $t('semanticTuning.precision') }}</th>
              <th class="th">{{ $t('semanticTuning.mode') }}</th>
              <th class="th"></th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100">
            <tr v-for="r in summary" :key="r.host_code + r.family">
              <td class="td font-mono text-xs">{{ r.host_code }}</td>
              <td class="td font-mono text-xs">{{ r.family }}</td>
              <td class="td text-end">{{ r.hits }}</td>
              <td class="td text-end">{{ r.recommended_block }}</td>
              <td class="td text-end">{{ r.shadow }}</td>
              <td class="td text-end">{{ r.enforced }}</td>
              <td class="td text-end">{{ r.true_positive }}</td>
              <td class="td text-end">{{ r.false_positive }}</td>
              <td class="td text-end">{{ r.precision === null ? '—' : (r.precision * 100).toFixed(1) + '%' }}</td>
              <td class="td text-xs">{{ modeLabel(r.mode) }} · {{ percent(r.rollout_bps) }}</td>
              <td class="td text-end">
                <button class="link" @click="prefill(r.host_code, r.family)">{{ $t('semanticTuning.stageThis') }}</button>
              </td>
            </tr>
            <tr v-if="!summary.length">
              <td colspan="11" class="px-4 py-6 text-center text-gray-400">{{ $t('semanticTuning.noHits') }}</td>
            </tr>
          </tbody>
        </table>
      </section>

      <!-- Hits -->
      <section class="bg-white rounded-xl shadow-sm overflow-hidden">
        <div class="px-4 pt-4 flex flex-wrap items-center gap-3">
          <h3 class="text-sm font-semibold text-gray-700 me-auto">{{ $t('semanticTuning.hitsTitle') }}</h3>
          <select v-model="hitFamily" @change="loadHits(1)" class="input text-xs w-40" :aria-label="$t('semanticTuning.family')">
            <option value="">{{ $t('semanticTuning.allFamilies') }}</option>
            <option v-for="f in policy?.families ?? []" :key="f" :value="f">{{ f }}</option>
          </select>
          <select v-model="hitOutcome" @change="loadHits(1)" class="input text-xs w-36" :aria-label="$t('semanticTuning.outcome')">
            <option value="">{{ $t('semanticTuning.allOutcomes') }}</option>
            <option value="shadow">{{ $t('semanticTuning.outcomeShadow') }}</option>
            <option value="enforced">{{ $t('semanticTuning.outcomeEnforced') }}</option>
          </select>
          <select v-model="hitLabel" @change="loadHits(1)" class="input text-xs w-40" :aria-label="$t('semanticTuning.label')">
            <option value="">{{ $t('semanticTuning.allLabels') }}</option>
            <option value="unlabelled">{{ $t('semanticTuning.unlabelled') }}</option>
            <option value="true_positive">{{ $t('semanticTuning.truePositive') }}</option>
            <option value="false_positive">{{ $t('semanticTuning.falsePositive') }}</option>
          </select>
        </div>
        <table class="w-full text-sm mt-2">
          <thead class="bg-gray-50 border-b">
            <tr>
              <th class="th">{{ $t('semanticTuning.time') }}</th>
              <th class="th">{{ $t('semanticTuning.site') }}</th>
              <th class="th">{{ $t('semanticTuning.family') }}</th>
              <th class="th">{{ $t('semanticTuning.ruleKeys') }}</th>
              <th class="th text-end">{{ $t('semanticTuning.score') }}</th>
              <th class="th">{{ $t('semanticTuning.outcome') }}</th>
              <th class="th">{{ $t('semanticTuning.label') }}</th>
              <th class="th">{{ $t('semanticTuning.note') }}</th>
              <th class="th"></th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100">
            <tr v-for="h in hits" :key="h.id">
              <td class="td text-xs text-gray-500 whitespace-nowrap">{{ fmtTime(h.created_at) }}</td>
              <td class="td font-mono text-xs">{{ h.host_code }}</td>
              <td class="td font-mono text-xs">{{ h.family ?? '—' }}</td>
              <td class="td font-mono text-xs">{{ ruleKeys(h) }}</td>
              <td class="td text-end">{{ h.request_score }}</td>
              <td class="td">
                <span :class="h.outcome === 'enforced' ? 'bg-red-100 text-red-700' : 'bg-amber-100 text-amber-700'" class="text-xs px-2 py-0.5 rounded">
                  {{ h.outcome === 'enforced' ? $t('semanticTuning.outcomeEnforced') : $t('semanticTuning.outcomeShadow') }}
                </span>
                <span class="ms-1 text-xs text-gray-500">{{ $t('semanticTuning.recommended', { action: h.recommendation }) }}</span>
              </td>
              <td class="td">
                <span v-if="h.label" :class="h.label === 'false_positive' ? 'bg-purple-100 text-purple-700' : 'bg-green-100 text-green-700'" class="text-xs px-2 py-0.5 rounded">
                  {{ h.label === 'false_positive' ? $t('semanticTuning.falsePositive') : $t('semanticTuning.truePositive') }}
                </span>
                <span v-else class="text-xs text-gray-400">—</span>
              </td>
              <td class="td">
                <input v-model="notes[h.id]" :placeholder="$t('semanticTuning.notePlaceholder')" maxlength="1000" class="input text-xs w-48" :aria-label="$t('semanticTuning.note')" />
              </td>
              <td class="td whitespace-nowrap text-end">
                <button class="link" @click="setLabel(h, 'true_positive')">{{ $t('semanticTuning.markTrue') }}</button>
                <button class="link ms-2" @click="setLabel(h, 'false_positive')">{{ $t('semanticTuning.markFalse') }}</button>
                <button v-if="h.label" class="link ms-2 text-gray-500" @click="clearLabel(h)">{{ $t('semanticTuning.clearLabel') }}</button>
              </td>
            </tr>
            <tr v-if="!hits.length">
              <td colspan="9" class="px-4 py-6 text-center text-gray-400">{{ $t('semanticTuning.noHits') }}</td>
            </tr>
          </tbody>
        </table>
        <div class="px-4 py-3 border-t flex items-center justify-between text-sm text-gray-500">
          <span>{{ $t('common.total') }}: {{ hitTotal }}</span>
          <div class="flex gap-2 items-center">
            <button @click="loadHits(hitPage - 1)" :disabled="hitPage <= 1" class="btn-secondary text-xs">{{ $t('common.prev') }}</button>
            <span>{{ hitPage }}</span>
            <button @click="loadHits(hitPage + 1)" :disabled="hitPage * pageSize >= hitTotal" class="btn-secondary text-xs">{{ $t('common.next') }}</button>
          </div>
        </div>
      </section>

      <!-- Stage -->
      <section class="bg-white rounded-xl shadow-sm p-4 space-y-3">
        <h3 class="text-sm font-semibold text-gray-700">{{ $t('semanticTuning.stageTitle') }}</h3>
        <p class="text-xs text-gray-500">{{ $t('semanticTuning.stageIntro') }}</p>
        <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
          <label class="text-sm text-gray-600">
            <span class="block mb-1">{{ $t('semanticTuning.family') }}</span>
            <select v-model="change.family" class="input w-full">
              <option v-for="f in policy?.families ?? []" :key="f" :value="f">{{ f }}</option>
            </select>
          </label>
          <label class="text-sm text-gray-600">
            <span class="block mb-1">{{ $t('semanticTuning.mode') }}</span>
            <select v-model="change.mode" class="input w-full">
              <option value="log_only">{{ $t('semanticTuning.modeShadow') }}</option>
              <option value="enforce">{{ $t('semanticTuning.modeEnforce') }}</option>
              <option value="off">{{ $t('semanticTuning.modeOff') }}</option>
              <option value="inherit">{{ $t('semanticTuning.modeInherit') }}</option>
            </select>
          </label>
          <label class="text-sm text-gray-600">
            <span class="block mb-1">{{ $t('semanticTuning.rollout') }}</span>
            <input v-model.number="rolloutPercent" type="number" min="0" max="100" step="0.01" :disabled="change.mode !== 'enforce'" class="input w-full" />
          </label>
        </div>
        <fieldset class="text-sm text-gray-600">
          <legend class="mb-1">{{ $t('semanticTuning.sites') }}</legend>
          <p class="text-xs text-gray-500 mb-1">{{ $t('semanticTuning.sitesHint') }}</p>
          <div class="flex flex-wrap gap-3">
            <label v-for="s in policy?.sites ?? []" :key="s.code" class="inline-flex items-center gap-1 text-xs">
              <input type="checkbox" :value="s.code" v-model="change.sites" />
              <span class="font-mono">{{ s.host }}</span>
              <span v-if="s.log_only_mode" class="text-amber-700">({{ $t('semanticTuning.siteLogOnly') }})</span>
            </label>
          </div>
        </fieldset>
        <label class="block text-sm text-gray-600">
          <span class="block mb-1">{{ $t('semanticTuning.reason') }}</span>
          <input v-model="reason" maxlength="1000" class="input w-full" :placeholder="$t('semanticTuning.reasonPlaceholder')" />
        </label>
        <div class="flex gap-2">
          <button class="btn-secondary" :disabled="busy" @click="previewChange">{{ $t('semanticTuning.preview') }}</button>
          <button class="btn-primary" :disabled="busy" @click="applyChange">{{ $t('semanticTuning.apply') }}</button>
        </div>

        <!-- Preview -->
        <div v-if="preview" class="border rounded-lg p-3 text-sm space-y-2 bg-gray-50">
          <div class="font-medium">{{ $t('semanticTuning.previewTitle', { hours: preview.window_hours }) }}</div>
          <p v-if="!preview.lane_runs" class="text-amber-800">{{ $t('semanticTuning.laneNotRunning') }}</p>
          <p>{{ $t('semanticTuning.previewSummary', { rows: preview.report.rows, changed: preview.report.changed, now: preview.report.blocks_now, next: preview.report.blocks_candidate }) }}</p>
          <ul v-if="Object.keys(preview.report.transitions).length" class="list-disc ms-5">
            <li v-for="(n, t) in preview.report.transitions" :key="t"><span class="font-mono">{{ t }}</span>: {{ n }}</li>
          </ul>
          <p v-if="falsePositivesBlocked > 0" class="text-red-700">{{ $t('semanticTuning.previewFalsePositives', { n: falsePositivesBlocked }) }}</p>
          <p v-if="preview.report.approximated_rows > 0" class="text-xs text-gray-500">{{ $t('semanticTuning.previewApproximated', { n: preview.report.approximated_rows }) }}</p>
          <p class="text-xs text-gray-500">{{ $t('semanticTuning.previewAssumptions') }}</p>
          <table v-if="preview.report.groups.length" class="w-full text-xs border border-gray-200">
            <thead class="bg-gray-100">
              <tr>
                <th class="th">{{ $t('semanticTuning.site') }}</th>
                <th class="th">{{ $t('semanticTuning.family') }}</th>
                <th class="th text-end">{{ $t('semanticTuning.hits') }}</th>
                <th class="th text-end">{{ $t('semanticTuning.toBlock') }}</th>
                <th class="th text-end">{{ $t('semanticTuning.toLog') }}</th>
                <th class="th text-end">{{ $t('semanticTuning.toNone') }}</th>
                <th class="th text-end">{{ $t('semanticTuning.falsePositive') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="g in preview.report.groups" :key="g.host_code + g.family" class="border-t border-gray-100">
                <td class="td font-mono">{{ g.host_code }}</td>
                <td class="td font-mono">{{ g.family }}</td>
                <td class="td text-end">{{ g.rows }}</td>
                <td class="td text-end">{{ g.to_block }}</td>
                <td class="td text-end">{{ g.to_log }}</td>
                <td class="td text-end">{{ g.to_none }}</td>
                <td class="td text-end">{{ g.false_positive_to_block }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- Policy in force and history -->
      <section class="bg-white rounded-xl shadow-sm p-4 space-y-3">
        <h3 class="text-sm font-semibold text-gray-700">{{ $t('semanticTuning.policyTitle') }}</h3>
        <table class="w-full text-sm">
          <thead class="bg-gray-50 border-b">
            <tr>
              <th class="th">{{ $t('semanticTuning.site') }}</th>
              <th class="th">{{ $t('semanticTuning.family') }}</th>
              <th class="th">{{ $t('semanticTuning.mode') }}</th>
              <th class="th text-end">{{ $t('semanticTuning.rollout') }}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100">
            <tr v-for="e in policy?.entries ?? []" :key="e.host_code + e.family">
              <td class="td font-mono text-xs">{{ e.host_code === '*' ? $t('semanticTuning.allSites') : e.host_code }}</td>
              <td class="td font-mono text-xs">{{ e.family }}</td>
              <td class="td text-xs">{{ modeLabel(e.mode) }}</td>
              <td class="td text-end">{{ e.mode === 'enforce' ? percent(e.rollout_bps) : '—' }}</td>
            </tr>
            <tr v-if="!(policy?.entries ?? []).length">
              <td colspan="4" class="px-4 py-4 text-center text-gray-400">{{ $t('semanticTuning.noEntries') }}</td>
            </tr>
          </tbody>
        </table>

        <h4 class="text-sm font-semibold text-gray-700 pt-2">{{ $t('semanticTuning.historyTitle') }}</h4>
        <label class="block text-sm text-gray-600">
          <span class="block mb-1">{{ $t('semanticTuning.rollbackReason') }}</span>
          <input v-model="rollbackReason" maxlength="1000" class="input w-full" :placeholder="$t('semanticTuning.rollbackReasonPlaceholder')" />
        </label>
        <table class="w-full text-sm">
          <thead class="bg-gray-50 border-b">
            <tr>
              <th class="th">{{ $t('semanticTuning.version') }}</th>
              <th class="th">{{ $t('semanticTuning.time') }}</th>
              <th class="th">{{ $t('semanticTuning.by') }}</th>
              <th class="th">{{ $t('semanticTuning.action') }}</th>
              <th class="th">{{ $t('semanticTuning.reason') }}</th>
              <th class="th text-end">{{ $t('semanticTuning.entries') }}</th>
              <th class="th"></th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100">
            <tr v-for="v in versions" :key="v.id">
              <td class="td">v{{ v.id }}</td>
              <td class="td text-xs text-gray-500 whitespace-nowrap">{{ fmtTime(v.created_at) }}</td>
              <td class="td text-xs">{{ v.created_by }}</td>
              <td class="td text-xs">
                {{ v.action === 'rollback' ? $t('semanticTuning.actionRollback', { v: v.rolled_back_to }) : $t('semanticTuning.actionStage') }}
              </td>
              <td class="td text-xs">{{ v.reason || '—' }}</td>
              <td class="td text-end">{{ v.entries.length }}</td>
              <td class="td whitespace-nowrap text-end">
                <template v-if="v.id !== policy?.version">
                  <button class="link" :disabled="busy" @click="previewVersion(v.id)">{{ $t('semanticTuning.preview') }}</button>
                  <button class="link ms-2" :disabled="busy" @click="restore(v.id)">{{ $t('semanticTuning.restore') }}</button>
                </template>
                <span v-else class="text-xs text-green-700">{{ $t('semanticTuning.inForce') }}</span>
              </td>
            </tr>
            <tr v-if="!versions.length">
              <td colspan="7" class="px-4 py-4 text-center text-gray-400">{{ $t('semanticTuning.noVersions') }}</td>
            </tr>
          </tbody>
        </table>
        <button v-if="policy && policy.version > 0" class="btn-secondary" :disabled="busy" @click="restore(null)">{{ $t('semanticTuning.rollbackLast') }}</button>
      </section>
    </div>
  </Layout>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import {
  semanticPolicyApi,
  type SemanticHit,
  type SemanticPolicyState,
  type SemanticPolicyVersion,
  type SemanticPreview,
  type SemanticStageChange,
  type SemanticSummaryRow,
} from '../api'

const { t } = useI18n()

const pageSize = 50
const policy = ref<SemanticPolicyState | null>(null)
const versions = ref<SemanticPolicyVersion[]>([])
const summary = ref<SemanticSummaryRow[]>([])
const hits = ref<SemanticHit[]>([])
const hitTotal = ref(0)
const hitPage = ref(1)
const hitFamily = ref('')
const hitOutcome = ref('')
const hitLabel = ref('')
const notes = ref<Record<string, string>>({})
const site = ref('')
const hours = ref(24)
const error = ref('')
const notice = ref('')
const busy = ref(false)
const change = ref<SemanticStageChange>({ family: 'sql_injection', mode: 'enforce', rollout_bps: 0, sites: [] })
const rolloutPercent = ref(1)
const reason = ref('')
const rollbackReason = ref('')
const preview = ref<SemanticPreview | null>(null)

const falsePositivesBlocked = computed(() =>
  (preview.value?.report.groups ?? []).reduce((n, g) => n + g.false_positive_to_block, 0),
)

function apiError(e: any): string {
  return e?.response?.data?.error || e?.message || t('semanticTuning.requestFailed')
}

/** The label of a lane mode as the API names it; an unknown value is shown as is. */
function modeLabel(mode: string): string {
  const keys: Record<string, string> = {
    log_only: 'semanticTuning.modeShadow',
    enforce: 'semanticTuning.modeEnforce',
    off: 'semanticTuning.modeOff',
  }
  const key = keys[mode]
  return key ? t(key) : mode
}

function percent(bps: number): string {
  return `${(bps / 100).toFixed(2).replace(/\.?0+$/, '')}%`
}

function fmtTime(ts: string): string {
  return new Date(ts).toLocaleString()
}

function ruleKeys(h: SemanticHit): string {
  const keys = new Set<string>()
  for (const s of h.signals) if (s.rule_key) keys.add(s.rule_key)
  return [...keys].join(', ') || '—'
}

function currentChange(): SemanticStageChange {
  const pct = Number.isFinite(rolloutPercent.value) ? rolloutPercent.value : 0
  return {
    family: change.value.family,
    mode: change.value.mode,
    rollout_bps: Math.round(Math.min(100, Math.max(0, pct)) * 100),
    sites: [...change.value.sites],
  }
}

async function loadPolicy() {
  const [p, v] = await Promise.all([semanticPolicyApi.get(), semanticPolicyApi.versions(50)])
  policy.value = p.data.data
  versions.value = v.data.data
}

async function loadSummary() {
  const r = await semanticPolicyApi.summary(site.value, hours.value)
  summary.value = r.data.data
}

async function loadHits(page = hitPage.value) {
  if (page < 1) return
  try {
    const r = await semanticPolicyApi.hits({
      host_code: site.value || undefined,
      family: hitFamily.value || undefined,
      outcome: hitOutcome.value || undefined,
      label: hitLabel.value || undefined,
      hours: hours.value,
      page,
      page_size: pageSize,
    })
    hits.value = r.data.data
    hitTotal.value = r.data.total
    hitPage.value = page
    for (const h of hits.value) {
      if (notes.value[h.id] === undefined) notes.value[h.id] = h.label_note ?? ''
    }
  } catch (e) {
    error.value = apiError(e)
  }
}

async function reloadData() {
  error.value = ''
  try {
    await Promise.all([loadSummary(), loadHits(1)])
  } catch (e) {
    error.value = apiError(e)
  }
}

async function reloadAll() {
  error.value = ''
  try {
    await loadPolicy()
    await reloadData()
  } catch (e) {
    error.value = apiError(e)
  }
}

function prefill(hostCode: string, family: string) {
  change.value = { family, mode: 'enforce', rollout_bps: 0, sites: [hostCode] }
  preview.value = null
}

async function setLabel(h: SemanticHit, label: string) {
  error.value = ''
  try {
    await semanticPolicyApi.label(h.id, label, notes.value[h.id] ?? '')
    await reloadData()
  } catch (e) {
    error.value = apiError(e)
  }
}

async function clearLabel(h: SemanticHit) {
  error.value = ''
  try {
    await semanticPolicyApi.unlabel(h.id)
    notes.value[h.id] = ''
    await reloadData()
  } catch (e) {
    error.value = apiError(e)
  }
}

async function run(action: () => Promise<void>) {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    await action()
  } catch (e) {
    error.value = apiError(e)
  } finally {
    busy.value = false
  }
}

function previewChange() {
  return run(async () => {
    const r = await semanticPolicyApi.previewChange(currentChange(), hours.value)
    preview.value = r.data.data
  })
}

function previewVersion(id: number) {
  return run(async () => {
    const r = await semanticPolicyApi.previewVersion(id, hours.value)
    preview.value = r.data.data
  })
}

function applyChange() {
  if (!window.confirm(t('semanticTuning.confirmApply'))) return
  return run(async () => {
    const r = await semanticPolicyApi.stage(currentChange(), reason.value.trim())
    notice.value = t('semanticTuning.applied', { v: r.data.data.id })
    reason.value = ''
    preview.value = null
    await reloadAll()
  })
}

function restore(id: number | null) {
  const why = rollbackReason.value.trim()
  if (!why) {
    error.value = t('semanticTuning.rollbackNeedsReason')
    return
  }
  if (!window.confirm(t('semanticTuning.confirmRollback'))) return
  return run(async () => {
    const r = await semanticPolicyApi.rollback(id, why)
    notice.value = t('semanticTuning.rolledBack', { v: r.data.data.id, to: r.data.data.rolled_back_to })
    rollbackReason.value = ''
    preview.value = null
    await reloadAll()
  })
}

onMounted(reloadAll)
</script>

<style scoped>
.input { @apply border border-gray-300 rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500; }
.btn-primary { @apply bg-blue-600 text-white px-4 py-2 rounded-md text-sm font-medium hover:bg-blue-700 disabled:opacity-50; }
.btn-secondary { @apply bg-white text-gray-700 border border-gray-300 px-4 py-2 rounded-md text-sm font-medium hover:bg-gray-50 disabled:opacity-50; }
.link { @apply text-blue-600 text-xs hover:underline disabled:opacity-50; }
.th { @apply text-start px-3 py-2 font-medium text-gray-600; }
.td { @apply px-3 py-2; }
</style>

<template>
  <Layout>
    <div class="p-6 space-y-5">
      <div>
        <h2 class="text-xl font-semibold text-gray-800 mb-2">{{ $t('apiSecurity.title') }}</h2>
        <p class="text-sm text-gray-600">{{ $t('apiSecurity.intro') }}</p>
      </div>

      <div v-if="error" class="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700" role="alert">
        {{ error }}
      </div>
      <div v-if="notice" class="rounded-lg border border-green-200 bg-green-50 px-4 py-3 text-sm text-green-800" role="status">
        {{ notice }}
      </div>

      <!-- Sites -->
      <section class="bg-white rounded-xl shadow-sm overflow-hidden">
        <div class="px-4 pt-4 flex flex-wrap items-end gap-3">
          <h3 class="text-sm font-semibold text-gray-700 mr-auto">{{ $t('apiSecurity.sitesTitle') }}</h3>
          <button @click="loadSites" class="btn-secondary">{{ $t('common.refresh') }}</button>
        </div>
        <table class="w-full text-sm mt-2">
          <thead class="bg-gray-50 border-b">
            <tr>
              <th class="th">{{ $t('apiSecurity.site') }}</th>
              <th class="th">{{ $t('apiSecurity.document') }}</th>
              <th class="th text-right">{{ $t('apiSecurity.operations') }}</th>
              <th class="th">{{ $t('apiSecurity.version') }}</th>
              <th class="th">{{ $t('apiSecurity.state') }}</th>
              <th class="th"></th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100">
            <tr v-for="s in sites" :key="s.host_code" :class="s.host_code === site ? 'bg-blue-50' : ''">
              <td class="td"><span class="font-mono text-xs">{{ s.host }}</span> <span class="text-xs text-gray-400">({{ s.host_code }})</span></td>
              <td class="td text-xs">{{ s.spec ? `${s.spec.title} ${s.spec.api_version} (OpenAPI ${s.spec.openapi})` : '—' }}</td>
              <td class="td text-right">{{ s.spec?.operations ?? '—' }}</td>
              <td class="td">{{ s.policy_version ? 'v' + s.policy_version : '—' }}</td>
              <td class="td">
                <span v-if="s.enforcing" class="text-xs px-2 py-0.5 rounded bg-red-100 text-red-700">{{ $t('apiSecurity.enforcing') }}</span>
                <span v-else-if="s.policy" class="text-xs px-2 py-0.5 rounded bg-amber-100 text-amber-700">{{ $t('apiSecurity.observing') }}</span>
                <span v-else class="text-xs text-gray-400">{{ $t('apiSecurity.noPolicy') }}</span>
                <span v-if="s.log_only_mode" class="ml-1 text-xs text-amber-700">({{ $t('apiSecurity.siteLogOnly') }})</span>
              </td>
              <td class="td text-right"><button class="link" @click="select(s.host_code)">{{ $t('apiSecurity.manage') }}</button></td>
            </tr>
            <tr v-if="!sites.length">
              <td colspan="6" class="px-4 py-6 text-center text-gray-400">{{ $t('apiSecurity.noSites') }}</td>
            </tr>
          </tbody>
        </table>
      </section>

      <template v-if="site && detail">
        <!-- Policy in force -->
        <section class="bg-white rounded-xl shadow-sm p-4 space-y-3">
          <h3 class="text-sm font-semibold text-gray-700">{{ $t('apiSecurity.policyTitle', { site }) }}</h3>
          <div class="grid grid-cols-1 md:grid-cols-4 gap-3 text-sm">
            <div>
              <div class="text-gray-500 text-xs">{{ $t('apiSecurity.document') }}</div>
              <div class="font-medium">{{ detail.spec ? `v${detail.spec.version} · ${detail.spec.title} ${detail.spec.api_version}` : $t('apiSecurity.noDocument') }}</div>
            </div>
            <div>
              <div class="text-gray-500 text-xs">{{ $t('apiSecurity.version') }}</div>
              <div class="font-medium">
                {{ detail.version ? 'v' + detail.version.id : '—' }}
                <span v-if="detail.version && detail.applied_version !== detail.version.id" class="text-amber-700">({{ $t('apiSecurity.appliedVersion', { v: detail.applied_version ?? '—' }) }})</span>
              </div>
            </div>
            <div>
              <div class="text-gray-500 text-xs">{{ $t('apiSecurity.unsupported') }}</div>
              <div class="font-medium">{{ detail.spec?.unsupported.length ?? 0 }}</div>
            </div>
            <div>
              <div class="text-gray-500 text-xs">{{ $t('apiSecurity.sha256') }}</div>
              <div class="font-mono text-xs truncate" :title="detail.spec?.sha256">{{ detail.spec?.sha256.slice(0, 16) ?? '—' }}</div>
            </div>
          </div>
          <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
            <label class="text-sm text-gray-600">
              <span class="block mb-1">{{ $t('apiSecurity.defaultMode') }}</span>
              <select v-model="draft.default_mode" class="input w-full">
                <option v-for="m in modes" :key="m" :value="m">{{ modeLabel(m) }}</option>
              </select>
            </label>
            <label class="text-sm text-gray-600">
              <span class="block mb-1">{{ $t('apiSecurity.unknownEndpoint') }}</span>
              <select v-model="draft.unknown_endpoint" class="input w-full">
                <option v-for="m in modes" :key="m" :value="m">{{ modeLabel(m) }}</option>
              </select>
            </label>
            <label class="text-sm text-gray-600 inline-flex items-center gap-2 mt-6">
              <input type="checkbox" v-model="draft.inventory" />
              <span>{{ $t('apiSecurity.inventoryOn') }}</span>
            </label>
          </div>

          <h4 class="text-sm font-semibold text-gray-700 pt-2">{{ $t('apiSecurity.routesTitle') }}</h4>
          <p class="text-xs text-gray-500">{{ $t('apiSecurity.routesIntro') }}</p>
          <table class="w-full text-sm">
            <thead class="bg-gray-50 border-b">
              <tr>
                <th class="th">{{ $t('apiSecurity.method') }}</th>
                <th class="th">{{ $t('apiSecurity.path') }}</th>
                <th class="th">{{ $t('apiSecurity.parameters') }}</th>
                <th class="th">{{ $t('apiSecurity.body') }}</th>
                <th class="th">{{ $t('apiSecurity.mode') }}</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-100">
              <tr v-for="o in detail.operations" :key="key(o.operation.method, o.operation.path)">
                <td class="td font-mono text-xs">{{ o.operation.method }}</td>
                <td class="td font-mono text-xs">{{ o.operation.path }}</td>
                <td class="td text-xs text-gray-600">{{ params(o.operation) }}</td>
                <td class="td text-xs text-gray-600">{{ o.operation.body ? o.operation.body.join(', ') + (o.operation.body_required ? ' *' : '') : '—' }}</td>
                <td class="td">
                  <select v-model="routeModes[key(o.operation.method, o.operation.path)]" class="input text-xs w-36" :aria-label="$t('apiSecurity.mode')">
                    <option v-for="m in modes" :key="m" :value="m">{{ modeLabel(m) }}</option>
                  </select>
                </td>
              </tr>
              <tr v-if="!detail.operations.length">
                <td colspan="5" class="px-4 py-4 text-center text-gray-400">{{ $t('apiSecurity.noOperations') }}</td>
              </tr>
            </tbody>
          </table>
          <p v-if="detail.stale_routes.length" class="text-xs text-amber-800 bg-amber-50 rounded px-3 py-2">
            {{ $t('apiSecurity.staleRoutes', { n: detail.stale_routes.length }) }}
          </p>
          <label class="block text-sm text-gray-600">
            <span class="block mb-1">{{ $t('apiSecurity.reason') }}</span>
            <input v-model="reason" maxlength="1000" class="input w-full" :placeholder="$t('apiSecurity.reasonPlaceholder')" />
          </label>
          <p v-if="enforcesMore" class="text-xs text-red-700">{{ $t('apiSecurity.enforceNote') }}</p>
          <button class="btn-primary" :disabled="busy" @click="saveModes">{{ $t('apiSecurity.saveModes') }}</button>
        </section>

        <!-- Import -->
        <section class="bg-white rounded-xl shadow-sm p-4 space-y-3">
          <h3 class="text-sm font-semibold text-gray-700">{{ $t('apiSecurity.importTitle') }}</h3>
          <p class="text-xs text-gray-500">{{ $t('apiSecurity.importIntro') }}</p>
          <label class="block text-sm text-gray-600">
            <span class="block mb-1">{{ $t('apiSecurity.file') }}</span>
            <input type="file" accept=".json,.yaml,.yml" @change="readFile" class="text-sm" />
          </label>
          <textarea v-model="doc" rows="8" class="input w-full font-mono text-xs" :placeholder="$t('apiSecurity.documentPlaceholder')" :aria-label="$t('apiSecurity.document')"></textarea>
          <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
            <label class="text-sm text-gray-600">
              <span class="block mb-1">{{ $t('apiSecurity.basePath') }}</span>
              <input v-model="basePath" class="input w-full" :placeholder="$t('apiSecurity.basePathPlaceholder')" />
            </label>
            <label class="text-sm text-gray-600">
              <span class="block mb-1">{{ $t('apiSecurity.note') }}</span>
              <input v-model="note" maxlength="1000" class="input w-full" />
            </label>
            <label class="text-sm text-gray-600 inline-flex items-center gap-2 mt-6">
              <input type="checkbox" v-model="activateOnImport" />
              <span>{{ $t('apiSecurity.activateOnImport') }}</span>
            </label>
          </div>
          <div class="flex gap-2">
            <button class="btn-secondary" :disabled="busy || !doc.trim()" @click="validate">{{ $t('apiSecurity.validate') }}</button>
            <button class="btn-primary" :disabled="busy || !doc.trim()" @click="importDoc">{{ $t('apiSecurity.import') }}</button>
          </div>
          <div v-if="report" class="border rounded-lg p-3 text-sm space-y-2 bg-gray-50">
            <div class="font-medium">{{ $t('apiSecurity.reportSummary', { title: report.title, version: report.api_version, openapi: report.openapi, ops: report.operations.length }) }}</div>
            <p v-if="!report.unsupported.length" class="text-green-700">{{ $t('apiSecurity.reportAllSupported') }}</p>
            <template v-else>
              <p class="text-amber-800">{{ $t('apiSecurity.reportUnsupported', { n: report.unsupported.length + report.unsupported_not_listed }) }}</p>
              <ul class="list-disc ml-5 max-h-64 overflow-auto text-xs">
                <li v-for="(u, i) in report.unsupported" :key="i"><span class="font-mono">{{ u.pointer }}</span>: {{ u.feature }}</li>
              </ul>
            </template>
          </div>
        </section>

        <!-- Documents -->
        <section class="bg-white rounded-xl shadow-sm p-4 space-y-3">
          <h3 class="text-sm font-semibold text-gray-700">{{ $t('apiSecurity.documentsTitle') }}</h3>
          <label class="block text-sm text-gray-600">
            <span class="block mb-1">{{ $t('apiSecurity.changeReason') }}</span>
            <input v-model="changeReason" maxlength="1000" class="input w-full" :placeholder="$t('apiSecurity.changeReasonPlaceholder')" />
          </label>
          <table class="w-full text-sm">
            <thead class="bg-gray-50 border-b">
              <tr>
                <th class="th">{{ $t('apiSecurity.version') }}</th>
                <th class="th">{{ $t('apiSecurity.document') }}</th>
                <th class="th text-right">{{ $t('apiSecurity.operations') }}</th>
                <th class="th text-right">{{ $t('apiSecurity.unsupported') }}</th>
                <th class="th">{{ $t('apiSecurity.time') }}</th>
                <th class="th">{{ $t('apiSecurity.by') }}</th>
                <th class="th"></th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-100">
              <tr v-for="d in specs" :key="d.id">
                <td class="td">v{{ d.version }}</td>
                <td class="td text-xs">{{ d.title }} {{ d.api_version }} <span class="text-gray-400">({{ d.source_format }}, OpenAPI {{ d.openapi }})</span><div v-if="d.note" class="text-gray-500">{{ d.note }}</div></td>
                <td class="td text-right">{{ d.operations }}</td>
                <td class="td text-right">{{ d.unsupported.length }}</td>
                <td class="td text-xs text-gray-500 whitespace-nowrap">{{ fmtTime(d.created_at) }}</td>
                <td class="td text-xs">{{ d.created_by }}</td>
                <td class="td text-right whitespace-nowrap">
                  <span v-if="d.id === detail.policy.spec_id" class="text-xs text-green-700">{{ $t('apiSecurity.inForce') }}</span>
                  <button v-else class="link" :disabled="busy" @click="activateSpec(d.id)">{{ $t('apiSecurity.activate') }}</button>
                </td>
              </tr>
              <tr v-if="!specs.length">
                <td colspan="7" class="px-4 py-4 text-center text-gray-400">{{ $t('apiSecurity.noDocuments') }}</td>
              </tr>
            </tbody>
          </table>
        </section>

        <!-- Inventory -->
        <section class="bg-white rounded-xl shadow-sm overflow-hidden">
          <div class="px-4 pt-4 flex flex-wrap items-end gap-3">
            <h3 class="text-sm font-semibold text-gray-700 mr-auto">{{ $t('apiSecurity.inventoryTitle') }}</h3>
            <label class="text-sm text-gray-600">
              <span class="block mb-1">{{ $t('apiSecurity.window') }}</span>
              <select v-model.number="hours" @change="loadInventory" class="input w-40">
                <option :value="24">{{ $t('apiSecurity.last24h') }}</option>
                <option :value="168">{{ $t('apiSecurity.last7d') }}</option>
                <option :value="720">{{ $t('apiSecurity.last30d') }}</option>
              </select>
            </label>
          </div>
          <p v-if="inventory" class="px-4 pt-2 text-xs text-gray-500">
            {{ inventory.inventory ? $t('apiSecurity.inventoryNote', { s: inventory.flush_interval_secs }) : $t('apiSecurity.inventoryOff') }}
          </p>
          <table class="w-full text-sm mt-2">
            <thead class="bg-gray-50 border-b">
              <tr>
                <th class="th">{{ $t('apiSecurity.method') }}</th>
                <th class="th">{{ $t('apiSecurity.route') }}</th>
                <th class="th">{{ $t('apiSecurity.documented') }}</th>
                <th class="th text-right">{{ $t('apiSecurity.hits') }}</th>
                <th class="th text-right">{{ $t('apiSecurity.violations') }}</th>
                <th class="th">{{ $t('apiSecurity.firstSeen') }}</th>
                <th class="th">{{ $t('apiSecurity.lastSeen') }}</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-100">
              <tr v-for="r in inventory?.routes ?? []" :key="key(r.method, r.route)">
                <td class="td font-mono text-xs">{{ r.method }}</td>
                <td class="td font-mono text-xs">{{ r.route }}</td>
                <td class="td">
                  <span v-if="r.documented" class="text-xs px-2 py-0.5 rounded bg-green-100 text-green-700">{{ $t('apiSecurity.yes') }}</span>
                  <span v-else class="text-xs px-2 py-0.5 rounded bg-amber-100 text-amber-700">{{ $t('apiSecurity.undocumented') }}</span>
                </td>
                <td class="td text-right">{{ r.hits }}</td>
                <td class="td text-right">{{ r.violations }}</td>
                <td class="td text-xs text-gray-500 whitespace-nowrap">{{ fmtTime(r.first_seen) }}</td>
                <td class="td text-xs text-gray-500 whitespace-nowrap">{{ fmtTime(r.last_seen) }}</td>
              </tr>
              <tr v-if="!(inventory?.routes ?? []).length">
                <td colspan="7" class="px-4 py-6 text-center text-gray-400">{{ $t('apiSecurity.noTraffic') }}</td>
              </tr>
            </tbody>
          </table>
          <div v-if="inventory?.documented_unseen.length" class="px-4 py-3 border-t text-sm">
            <div class="font-medium text-gray-700 mb-1">{{ $t('apiSecurity.unseenTitle', { n: inventory.documented_unseen.length }) }}</div>
            <ul class="text-xs font-mono text-gray-600 columns-1 md:columns-2">
              <li v-for="u in inventory.documented_unseen" :key="key(u.method, u.route)">{{ u.method }} {{ u.route }}</li>
            </ul>
          </div>
        </section>

        <!-- History -->
        <section class="bg-white rounded-xl shadow-sm p-4 space-y-3">
          <h3 class="text-sm font-semibold text-gray-700">{{ $t('apiSecurity.historyTitle') }}</h3>
          <label class="block text-sm text-gray-600">
            <span class="block mb-1">{{ $t('apiSecurity.rollbackReason') }}</span>
            <input v-model="rollbackReason" maxlength="1000" class="input w-full" :placeholder="$t('apiSecurity.rollbackReasonPlaceholder')" />
          </label>
          <table class="w-full text-sm">
            <thead class="bg-gray-50 border-b">
              <tr>
                <th class="th">{{ $t('apiSecurity.version') }}</th>
                <th class="th">{{ $t('apiSecurity.time') }}</th>
                <th class="th">{{ $t('apiSecurity.by') }}</th>
                <th class="th">{{ $t('apiSecurity.change') }}</th>
                <th class="th">{{ $t('apiSecurity.reason') }}</th>
                <th class="th"></th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-100">
              <tr v-for="v in versions" :key="v.id">
                <td class="td">v{{ v.id }}</td>
                <td class="td text-xs text-gray-500 whitespace-nowrap">{{ fmtTime(v.created_at) }}</td>
                <td class="td text-xs">{{ v.created_by }}</td>
                <td class="td text-xs">{{ actionLabel(v) }}</td>
                <td class="td text-xs">{{ v.reason || '—' }}</td>
                <td class="td text-right whitespace-nowrap">
                  <span v-if="v.id === detail.version?.id" class="text-xs text-green-700">{{ $t('apiSecurity.inForce') }}</span>
                  <button v-else class="link" :disabled="busy" @click="restore(v.id)">{{ $t('apiSecurity.restore') }}</button>
                </td>
              </tr>
              <tr v-if="!versions.length">
                <td colspan="6" class="px-4 py-4 text-center text-gray-400">{{ $t('apiSecurity.noVersions') }}</td>
              </tr>
            </tbody>
          </table>
          <button v-if="detail.version" class="btn-secondary" :disabled="busy" @click="restore(null)">{{ $t('apiSecurity.rollbackLast') }}</button>
        </section>
      </template>
    </div>
  </Layout>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import {
  apiSecurityApi,
  type ApiImportReport,
  type ApiImportRequest,
  type ApiInventory,
  type ApiModeChange,
  type ApiOperation,
  type ApiPolicyVersion,
  type ApiRouteMode,
  type ApiSchemaMode,
  type ApiSiteDetail,
  type ApiSiteRow,
  type ApiSpecSummary,
} from '../api'

const { t } = useI18n()

const modes: ApiSchemaMode[] = ['off', 'observe', 'enforce']
const sites = ref<ApiSiteRow[]>([])
const site = ref('')
const detail = ref<ApiSiteDetail | null>(null)
const specs = ref<ApiSpecSummary[]>([])
const versions = ref<ApiPolicyVersion[]>([])
const inventory = ref<ApiInventory | null>(null)
const hours = ref(168)
const draft = ref({ default_mode: 'observe' as ApiSchemaMode, unknown_endpoint: 'observe' as ApiSchemaMode, inventory: true })
const routeModes = ref<Record<string, ApiSchemaMode>>({})
const reason = ref('')
const changeReason = ref('')
const rollbackReason = ref('')
const doc = ref('')
const basePath = ref('')
const note = ref('')
const activateOnImport = ref(true)
const report = ref<ApiImportReport | null>(null)
const error = ref('')
const notice = ref('')
const busy = ref(false)

function apiError(e: any): string {
  return e?.response?.data?.error || e?.message || t('apiSecurity.requestFailed')
}

function fmtTime(ts: string): string {
  return new Date(ts).toLocaleString()
}

function key(method: string, path: string): string {
  return `${method} ${path}`
}

function modeLabel(m: ApiSchemaMode): string {
  return t(`apiSecurity.mode_${m}`)
}

function params(o: ApiOperation): string {
  const parts = [
    ...o.path_params.map((p) => `{${p}}`),
    ...o.query.map((p) => `?${p}`),
    ...o.headers.map((p) => `${p}:`),
  ]
  return parts.join(' ') || '—'
}

function actionLabel(v: ApiPolicyVersion): string {
  if (v.action === 'rollback') return t('apiSecurity.actionRollback', { v: v.rolled_back_to ?? 0 })
  return t(`apiSecurity.action_${v.action}`)
}

/** The change the form describes, against the policy in force. */
const pending = computed<ApiModeChange>(() => {
  const d = detail.value
  if (!d) return {}
  const change: ApiModeChange = {}
  if (draft.value.default_mode !== d.policy.default_mode) change.default_mode = draft.value.default_mode
  if (draft.value.unknown_endpoint !== d.policy.unknown_endpoint) change.unknown_endpoint = draft.value.unknown_endpoint
  if (draft.value.inventory !== d.policy.inventory) change.inventory = draft.value.inventory
  const routes: ApiRouteMode[] = []
  for (const o of d.operations) {
    const k = key(o.operation.method, o.operation.path)
    const want = routeModes.value[k]
    if (want && want !== o.mode) routes.push({ method: o.operation.method, path: o.operation.path, mode: want })
  }
  if (routes.length) change.routes = routes
  return change
})

const enforcesMore = computed(() => {
  const c = pending.value
  return c.default_mode === 'enforce' || c.unknown_endpoint === 'enforce' || (c.routes ?? []).some((r) => r.mode === 'enforce')
})

async function loadSites() {
  error.value = ''
  try {
    const r = await apiSecurityApi.sites()
    sites.value = r.data.data
    if (!site.value && sites.value.length) await select(sites.value[0].host_code)
  } catch (e) {
    error.value = apiError(e)
  }
}

async function loadSite() {
  const code = site.value
  const [d, s, v] = await Promise.all([apiSecurityApi.site(code), apiSecurityApi.specs(code), apiSecurityApi.versions(code)])
  detail.value = d.data.data
  specs.value = s.data.data
  versions.value = v.data.data
  const p = detail.value!.policy
  draft.value = { default_mode: p.default_mode, unknown_endpoint: p.unknown_endpoint, inventory: p.inventory }
  const m: Record<string, ApiSchemaMode> = {}
  for (const o of detail.value!.operations) m[key(o.operation.method, o.operation.path)] = o.mode
  routeModes.value = m
}

async function loadInventory() {
  if (!site.value) return
  try {
    const r = await apiSecurityApi.inventory(site.value, hours.value)
    inventory.value = r.data.data
  } catch (e) {
    error.value = apiError(e)
  }
}

async function select(code: string) {
  site.value = code
  report.value = null
  error.value = ''
  try {
    await loadSite()
    await loadInventory()
  } catch (e) {
    error.value = apiError(e)
  }
}

async function refresh() {
  const r = await apiSecurityApi.sites()
  sites.value = r.data.data
  await loadSite()
  await loadInventory()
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

function saveModes() {
  const change = pending.value
  if (!Object.keys(change).length) {
    error.value = t('apiSecurity.nothingChanged')
    return
  }
  const enforce = enforcesMore.value
  if (!window.confirm(t(enforce ? 'apiSecurity.confirmEnforce' : 'apiSecurity.confirmModes'))) return
  return run(async () => {
    const why = reason.value.trim()
    const r = enforce
      ? await apiSecurityApi.enforce(site.value, change, why)
      : await apiSecurityApi.setModes(site.value, change, why)
    if (r.status === 202) {
      notice.value = t('apiSecurity.awaitingApproval')
      return
    }
    notice.value = t('apiSecurity.applied', { v: r.data.data.id })
    reason.value = ''
    await refresh()
  })
}

function readFile(ev: Event) {
  const file = (ev.target as HTMLInputElement).files?.[0]
  if (!file) return
  file.text().then(
    (text) => {
      doc.value = text
      report.value = null
    },
    (e) => {
      error.value = apiError(e)
    },
  )
}

function importBody(): ApiImportRequest {
  return {
    document: doc.value,
    base_path: basePath.value.trim() || undefined,
    note: note.value.trim(),
    activate: activateOnImport.value,
  }
}

function validate() {
  return run(async () => {
    const r = await apiSecurityApi.validate(site.value, importBody())
    report.value = r.data.data
  })
}

function importDoc() {
  if (!window.confirm(t(activateOnImport.value ? 'apiSecurity.confirmImportActivate' : 'apiSecurity.confirmImport'))) return
  return run(async () => {
    const r = await apiSecurityApi.importSpec(site.value, importBody())
    report.value = r.data.data.report
    notice.value = t('apiSecurity.imported', { v: r.data.data.spec.version })
    doc.value = ''
    note.value = ''
    await refresh()
  })
}

function activateSpec(id: number) {
  const why = changeReason.value.trim()
  if (!why) {
    error.value = t('apiSecurity.needsReason')
    return
  }
  if (!window.confirm(t('apiSecurity.confirmActivate'))) return
  return run(async () => {
    const r = await apiSecurityApi.activate(site.value, id, why)
    notice.value = t('apiSecurity.applied', { v: r.data.data.id })
    changeReason.value = ''
    await refresh()
  })
}

function restore(id: number | null) {
  const why = rollbackReason.value.trim()
  if (!why) {
    error.value = t('apiSecurity.needsReason')
    return
  }
  if (!window.confirm(t('apiSecurity.confirmRollback'))) return
  return run(async () => {
    const r = await apiSecurityApi.rollback(site.value, id, why)
    notice.value = t('apiSecurity.rolledBack', { v: r.data.data.id, to: r.data.data.rolled_back_to })
    rollbackReason.value = ''
    await refresh()
  })
}

onMounted(loadSites)
</script>

<style scoped>
.input { @apply border border-gray-300 rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500; }
.btn-primary { @apply bg-blue-600 text-white px-4 py-2 rounded-md text-sm font-medium hover:bg-blue-700 disabled:opacity-50; }
.btn-secondary { @apply bg-white text-gray-700 border border-gray-300 px-4 py-2 rounded-md text-sm font-medium hover:bg-gray-50 disabled:opacity-50; }
.link { @apply text-blue-600 text-xs hover:underline disabled:opacity-50; }
.th { @apply text-left px-3 py-2 font-medium text-gray-600; }
.td { @apply px-3 py-2; }
</style>

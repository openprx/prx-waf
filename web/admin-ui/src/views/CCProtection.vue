<template>
  <Layout>
    <div class="p-6">
      <h2 class="text-xl font-semibold text-gray-800 mb-6">{{ $t('ccProtection.title') }}</h2>

      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <!-- LB Backends -->
        <section aria-labelledby="cc-backends-title" class="bg-white rounded-xl shadow-sm p-4">
          <div class="flex items-center justify-between mb-3">
            <h3 id="cc-backends-title" class="text-sm font-semibold text-gray-700">{{ $t('ccProtection.backends') }}</h3>
            <button @click="showBackendForm = !showBackendForm" class="text-xs text-blue-600">{{ $t('ccProtection.addBackend') }}</button>
          </div>

          <div v-if="showBackendForm" class="flex gap-2 mb-3">
            <input v-model="backendForm.backend_host" :placeholder="$t('ccProtection.backendHost')" class="input flex-1 text-sm" />
            <input v-model.number="backendForm.backend_port" :placeholder="$t('ccProtection.backendPort')" type="number" class="input w-20 text-sm" />
            <input v-model="backendForm.host_code" :placeholder="$t('ccProtection.hostCode')" class="input w-32 text-sm" />
            <button @click="addBackend" class="btn-primary text-xs">{{ $t('common.add') }}</button>
          </div>

          <div class="space-y-1">
            <div v-for="b in backends" :key="b.id"
                 class="flex items-center justify-between text-xs bg-gray-50 rounded px-2 py-1.5">
              <span class="font-mono">{{ b.backend_host }}:{{ b.backend_port }}</span>
              <div class="flex items-center gap-2">
                <span :class="b.is_healthy ? 'text-green-600' : 'text-red-500'">
                  {{ b.is_healthy ? $t('ccProtection.healthy') : $t('ccProtection.unhealthy') }}
                </span>
                <button @click="deleteBackend(b.id)" class="text-red-500 flex items-center">
                  <X :size="14" />
                </button>
              </div>
            </div>
            <p v-if="!backends.length" class="text-xs text-gray-400 text-center py-2">{{ $t('ccProtection.noBackends') }}</p>
          </div>
        </section>

        <!-- Hotlink Config (site-editor guarded: cancels stale GETs, preserves allowed_domains) -->
        <section aria-labelledby="cc-hotlink-title" class="bg-white rounded-xl shadow-sm p-4">
          <div class="flex items-center justify-between gap-2 mb-3">
            <h3 id="cc-hotlink-title" class="text-sm font-semibold text-gray-700">{{ $t('ccProtection.hotlink') }}</h3>
            <span v-if="hotlinkEditor.loading.value" class="text-xs text-gray-400">{{ $t('common.loading') }}</span>
          </div>
          <div v-if="hotlinkEditor.loadError.value" role="alert" class="mb-2 text-xs text-red-700 bg-red-50 rounded p-2">
            {{ hotlinkEditor.loadError.value }}
          </div>
          <div v-if="hotlinkEditor.saveError.value" role="alert" class="mb-2 text-xs text-red-700 bg-red-50 rounded p-2">
            {{ hotlinkEditor.saveError.value }}
          </div>
          <div v-if="hotlinkEditor.receipt.value" role="status" class="mb-2 text-xs text-green-700 bg-green-50 rounded p-2">
            {{ $t('ccProtection.hotlinkSaved') }} ({{ hotlinkEditor.receipt.value.status ?? 'applied' }})
          </div>
          <div class="space-y-3">
            <select
              :value="hotlinkEditor.siteCode.value"
              @change="onHotlinkSiteChange(($event.target as HTMLSelectElement).value)"
              :aria-label="$t('ccProtection.hostCode')"
              class="input text-sm w-full"
            >
              <option value="">{{ $t('ccProtection.selectSite') }}</option>
              <option v-for="s in hosts" :key="s.host_code" :value="s.host_code">{{ s.host }} ({{ s.host_code }})</option>
            </select>
            <div class="flex items-center gap-3">
              <label class="flex items-center gap-1 text-sm">
                <input type="checkbox" v-model="hotlinkEditor.draft.value.enabled" @change="hotlinkEditor.markDirty()" />
                {{ $t('ccProtection.enabled') }}
              </label>
              <label class="flex items-center gap-1 text-sm">
                <input type="checkbox" v-model="hotlinkEditor.draft.value.allow_empty_referer" @change="hotlinkEditor.markDirty()" />
                {{ $t('ccProtection.allowEmptyReferer') }}
              </label>
            </div>
            <div>
              <label class="block text-xs text-gray-600 mb-1">{{ $t('ccProtection.allowedDomains') }}</label>
              <textarea
                v-model="hotlinkEditor.draft.value.allowed_domains_text"
                @input="hotlinkEditor.markDirty()"
                rows="3"
                placeholder="example.com, cdn.example.com"
                class="input text-sm w-full font-mono"
              />
            </div>
            <label v-if="!hotlinkEditor.draft.value.allowed_domains_text.trim()" class="flex items-center gap-1 text-xs text-amber-700">
              <input type="checkbox" v-model="hotlinkEditor.draft.value.confirm_clear" />
              {{ $t('ccProtection.confirmClearDomains') }}
            </label>
            <input
              v-model="hotlinkEditor.draft.value.redirect_url"
              @input="hotlinkEditor.markDirty()"
              :placeholder="$t('ccProtection.redirectUrl')"
              :aria-label="$t('ccProtection.redirectUrl')"
              class="input text-sm w-full"
            />
            <button
              type="button"
              @click="saveHotlink"
              :disabled="!hotlinkEditor.siteCode.value || hotlinkEditor.loading.value || !!hotlinkEditor.loadError.value || hotlinkEditor.saving.value"
              class="btn-primary text-sm disabled:opacity-50"
            >{{ $t('common.save') }}</button>
          </div>
        </section>
      </div>

      <!-- Rate-limit policies (B06) -->
      <section aria-labelledby="cc-ratelimits-title" class="bg-white rounded-xl shadow-sm p-4 mt-6">
        <div class="flex flex-wrap items-center justify-between gap-3 mb-1">
          <h3 id="cc-ratelimits-title" class="text-sm font-semibold text-gray-700">{{ $t('ccProtection.rateLimits') }}</h3>
          <label class="flex items-center gap-2 text-sm">
            <span class="text-gray-600">{{ $t('ccProtection.site') }}</span>
            <select v-model="rlHost" @change="loadRateLimits" class="input text-sm" :aria-label="$t('ccProtection.site')">
              <option value="">{{ $t('ccProtection.selectSite') }}</option>
              <option v-for="h in hosts" :key="h.host_code" :value="h.host_code">
                {{ h.host }}:{{ h.port }} ({{ h.host_code }}){{ h.source === 'config_file' ? ` · ${$t('ccProtection.sourceConfigFile')}` : '' }}
              </option>
            </select>
          </label>
        </div>
        <p class="text-xs text-gray-500 mb-3">{{ $t('ccProtection.rateLimitsIntro') }}</p>

        <template v-if="rlHost">
          <p v-if="rlReadOnly" role="note" class="flex flex-wrap items-center gap-2 text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2 mb-3">
            <span class="font-semibold">{{ $t('ccProtection.sourceConfigFile') }}</span>
            <span>{{ $t('ccProtection.configFileReadOnly') }}</span>
          </p>
          <fieldset :disabled="rlReadOnly" class="min-w-0">
          <div class="overflow-x-auto">
            <table class="w-full text-xs">
              <thead>
                <tr class="text-start text-gray-500">
                  <th class="py-1 pe-2">{{ $t('ccProtection.enabledPolicy') }}</th>
                  <th class="py-1 pe-2">{{ $t('ccProtection.policyName') }}</th>
                  <th class="py-1 pe-2">{{ $t('ccProtection.methods') }}</th>
                  <th class="py-1 pe-2">{{ $t('ccProtection.path') }}</th>
                  <th class="py-1 pe-2">{{ $t('ccProtection.keyBy') }}</th>
                  <th class="py-1 pe-2">{{ $t('ccProtection.requests') }}</th>
                  <th class="py-1 pe-2">{{ $t('ccProtection.windowSecs') }}</th>
                  <th class="py-1 pe-2">{{ $t('ccProtection.burst') }}</th>
                  <th class="py-1 pe-2">{{ $t('ccProtection.action') }}</th>
                  <th class="py-1 pe-2">Scope</th>
                  <th class="py-1 pe-2">Cost</th>
                  <th class="py-1 pe-2">Priority</th>
                  <th class="py-1 pe-2">{{ $t('ccProtection.maxKeys') }}</th>
                  <th class="py-1"><span class="sr-only">{{ $t('ccProtection.remove') }}</span></th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(p, i) in policies" :key="i" class="align-top">
                  <td class="py-1 pe-2"><input type="checkbox" v-model="p.enabled" :aria-label="$t('ccProtection.enabledPolicy')" /></td>
                  <td class="py-1 pe-2"><input v-model="p.name" class="input text-xs w-28" :aria-label="$t('ccProtection.policyName')" /></td>
                  <td class="py-1 pe-2"><input v-model="p.methods" placeholder="GET, POST" class="input text-xs w-24" :aria-label="$t('ccProtection.methods')" /></td>
                  <td class="py-1 pe-2"><input v-model="p.path" placeholder="/api/users/{id}" class="input text-xs w-48 font-mono" :aria-label="$t('ccProtection.path')" /></td>
                  <td class="py-1 pe-2">
                    <select v-model="p.key" class="input text-xs" :aria-label="$t('ccProtection.keyBy')">
                      <option value="ip">{{ $t('ccProtection.keyIp') }}</option>
                      <option value="identity">{{ $t('ccProtection.keyIdentity') }}</option>
                    </select>
                  </td>
                  <td class="py-1 pe-2"><input v-model.number="p.requests" type="number" min="1" class="input text-xs w-20" :aria-label="$t('ccProtection.requests')" /></td>
                  <td class="py-1 pe-2"><input v-model.number="p.window_secs" type="number" min="1" class="input text-xs w-20" :aria-label="$t('ccProtection.windowSecs')" /></td>
                  <td class="py-1 pe-2"><input v-model.number="p.burst" type="number" min="1" class="input text-xs w-20" :aria-label="$t('ccProtection.burst')" /></td>
                  <td class="py-1 pe-2">
                    <select v-model="p.action" class="input text-xs" :aria-label="$t('ccProtection.action')">
                      <option value="block">{{ $t('ccProtection.actionBlock') }}</option>
                      <option value="log">{{ $t('ccProtection.actionLog') }}</option>
                    </select>
                  </td>
                  <td class="py-1 pe-2">
                    <select v-model="p.scope" class="input text-xs" aria-label="Scope">
                      <option value="node">node</option>
                      <option value="cluster">cluster</option>
                    </select>
                  </td>
                  <td class="py-1 pe-2"><input v-model.number="p.cost" type="number" min="1" max="1000" class="input text-xs w-16" aria-label="Cost" /></td>
                  <td class="py-1 pe-2"><input v-model.number="p.priority" type="number" class="input text-xs w-16" aria-label="Priority" /></td>
                  <td class="py-1 pe-2"><input v-model.number="p.max_keys" type="number" min="1" class="input text-xs w-24" :aria-label="$t('ccProtection.maxKeys')" /></td>
                  <td class="py-1">
                    <button @click="policies.splice(i, 1)" class="text-red-500 flex items-center" :aria-label="$t('ccProtection.remove')" :title="$t('ccProtection.remove')">
                      <X :size="14" />
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
            <p v-if="!policies.length" class="text-xs text-gray-400 text-center py-2">{{ $t('ccProtection.noPolicies') }}</p>
          </div>
          <button v-if="!rlReadOnly" @click="addPolicy" class="text-xs text-blue-600 mt-2">{{ $t('ccProtection.addPolicy') }}</button>

          <h4 class="text-xs font-semibold text-gray-700 mt-4 mb-2">{{ $t('ccProtection.identity') }}</h4>
          <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div class="space-y-2">
              <label class="block text-xs text-gray-600">{{ $t('ccProtection.apiKeyHeader') }}
                <input v-model="identity.api_key_header" placeholder="x-api-key" class="input text-sm w-full font-mono" />
              </label>
              <div class="text-xs text-gray-600">{{ $t('ccProtection.apiKeys') }}</div>
              <div v-for="(k, i) in apiKeys" :key="i" class="flex items-center gap-2">
                <input v-model="k.id" :placeholder="$t('ccProtection.apiKeyId')" class="input text-xs w-32" :aria-label="$t('ccProtection.apiKeyId')" />
                <span v-if="k.sha256 && !k.key" class="text-xs text-gray-500 font-mono" :title="k.sha256">{{ k.sha256.slice(0, 12) }}… {{ $t('ccProtection.apiKeyStored') }}</span>
                <input v-else v-model="k.key" type="password" autocomplete="new-password" :placeholder="$t('ccProtection.apiKeyValue')" class="input text-xs flex-1" :aria-label="$t('ccProtection.apiKeyValue')" />
                <button @click="apiKeys.splice(i, 1)" class="text-red-500 flex items-center" :aria-label="$t('ccProtection.remove')" :title="$t('ccProtection.remove')">
                  <X :size="14" />
                </button>
              </div>
              <button v-if="!rlReadOnly" @click="apiKeys.push({ id: '', sha256: '', key: '' })" class="text-xs text-blue-600">{{ $t('ccProtection.addApiKey') }}</button>
              <label class="block text-xs text-gray-600">{{ $t('ccProtection.hmacSecret') }}
                <input v-model="identity.api_key_hmac_secret" type="password" autocomplete="new-password" class="input text-sm w-full" />
              </label>
            </div>
            <div class="space-y-2">
              <label class="block text-xs text-gray-600">{{ $t('ccProtection.jwtAlgorithm') }}
                <select v-model="jwt.algorithm" class="input text-sm w-full">
                  <option value="">{{ $t('ccProtection.jwtNone') }}</option>
                  <option v-for="a in jwtAlgorithms" :key="a" :value="a">{{ a }}</option>
                </select>
              </label>
              <template v-if="jwt.algorithm">
                <label class="block text-xs text-gray-600">{{ $t('ccProtection.jwtKey') }}
                  <input v-if="jwt.algorithm.startsWith('HS')" v-model="jwt.key" type="password" autocomplete="new-password" class="input text-sm w-full" />
                  <textarea v-else v-model="jwt.key" rows="3" class="input text-xs w-full font-mono" placeholder='{"kty":"RSA","n":"…","e":"AQAB"}'></textarea>
                </label>
                <label class="block text-xs text-gray-600">{{ $t('ccProtection.jwtIssuer') }}
                  <input v-model="jwt.issuer" class="input text-sm w-full" />
                </label>
                <label class="block text-xs text-gray-600">{{ $t('ccProtection.jwtAudience') }}
                  <input v-model="jwt.audience" class="input text-sm w-full" />
                </label>
              </template>
            </div>
          </div>

          </fieldset>

          <div v-if="!rlReadOnly" class="flex items-center gap-3 mt-4">
            <button type="button" @click="saveRateLimits" :disabled="rlSaving" class="btn-primary text-sm">{{ $t('ccProtection.saveRateLimits') }}</button>
            <span v-if="rlMessage" role="status" :class="rlError ? 'text-red-600' : 'text-green-600'" class="text-xs">{{ rlMessage }}</span>
          </div>
        </template>
      </section>
    </div>
  </Layout>
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { X } from 'lucide-vue-next'
import { ccApi } from '../api'
import { useSiteEditor } from '../composables/useSiteEditor'
import Layout from '../components/Layout.vue'

const { t } = useI18n()

interface HotlinkDraft {
  enabled: boolean
  allow_empty_referer: boolean
  allowed_domains_text: string
  confirm_clear: boolean
  redirect_url: string
}

const backends = ref<any[]>([])
const showBackendForm = ref(false)
const backendForm = ref({ host_code: '', backend_host: '', backend_port: 8080 })
const hotlinkEditor = useSiteEditor<HotlinkDraft>(() => ({
  enabled: false,
  allow_empty_referer: true,
  allowed_domains_text: '',
  confirm_clear: false,
  redirect_url: '',
}))

async function load() {
  const r = await ccApi.listBackends()
  backends.value = r.data.data
}

async function addBackend() {
  await ccApi.createBackend(backendForm.value)
  load()
}

async function deleteBackend(id: string) {
  await ccApi.deleteBackend(id)
  load()
}

async function onHotlinkSiteChange(code: string) {
  await hotlinkEditor.selectSite(code, async (hostCode, signal) => {
    const resp = await ccApi.getHotlink(hostCode, signal)
    const row = resp.data?.data
    const domains: string[] = Array.isArray(row?.allowed_domains) ? row.allowed_domains : []
    return {
      data: {
        enabled: Boolean(row?.enabled),
        allow_empty_referer: row?.allow_empty_referer ?? true,
        allowed_domains_text: domains.join(', '),
        confirm_clear: false,
        redirect_url: row?.redirect_url ?? '',
      },
      version: typeof row?.version === 'number' ? row.version : null,
    }
  })
}

async function saveHotlink() {
  await hotlinkEditor.submit(async (hostCode, draft, expectedVersion) => {
    const allowedDomains = draft.allowed_domains_text
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0)
    const payload: Record<string, any> = {
      host_code: hostCode,
      enabled: draft.enabled,
      allow_empty_referer: draft.allow_empty_referer,
      redirect_url: draft.redirect_url.trim() || null,
    }
    if (allowedDomains.length > 0) {
      payload.allowed_domains = allowedDomains
    } else if (draft.confirm_clear) {
      payload.allowed_domains = []
      payload.confirm_clear = true
    }
    if (expectedVersion !== null) {
      payload.expected_version = expectedVersion
    }
    return ccApi.upsertHotlink(payload)
  })
}

onUnmounted(() => {
  hotlinkEditor.dispose()
})

// ─── Rate-limit policies (B06) ───────────────────────────────────────────────

interface PolicyRow {
  name: string
  enabled: boolean
  methods: string
  path: string
  key: 'ip' | 'identity'
  requests: number | null
  window_secs: number | null
  burst: number | null
  cost: number | null
  priority: number | null
  missing_identity_fallback: 'ip' | 'reject' | 'skip'
  key_ttl_secs: number | null
  scope: 'node' | 'cluster'
  consistency: 'strict' | 'bounded_eventual'
  degraded_policy: 'partition_share' | 'fail_closed' | 'fail_open'
  action: 'block' | 'log'
  max_keys: number | null
}
interface ApiKeyRow { id: string; sha256: string; key: string }

const jwtAlgorithms = ['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'EdDSA']
/** Sites from `GET /api/rate-limits`: `host_code`, `host`, `port`, `source`, `read_only`. */
const hosts = ref<any[]>([])
const rlHost = ref('')
/** The selected site is defined in the config file: shown, not editable. */
const rlReadOnly = ref(false)
const policies = ref<PolicyRow[]>([])
const apiKeys = ref<ApiKeyRow[]>([])
const identity = ref({ api_key_header: '', api_key_hmac_secret: '' })
const jwt = ref({ algorithm: '', key: '', issuer: '', audience: '' })
const rlSaving = ref(false)
const rlMessage = ref('')
const rlError = ref(false)

function addPolicy() {
  policies.value.push({
    name: '', enabled: true, methods: '', path: '/', key: 'ip',
    requests: 60, window_secs: 60, burst: null, cost: 1, priority: null,
    missing_identity_fallback: 'ip', key_ttl_secs: null, scope: 'node',
    consistency: 'strict', degraded_policy: 'partition_share',
    action: 'block', max_keys: null,
  })
}

async function loadHosts() {
  const r = await ccApi.listRateLimitSites()
  hosts.value = r.data.data ?? []
}

async function loadRateLimits() {
  rlMessage.value = ''
  rlReadOnly.value = false
  if (!rlHost.value) return
  const r = await ccApi.getRateLimits(rlHost.value)
  rlReadOnly.value = r.data.data?.read_only === true
  const cfg = r.data.data?.rate_limit ?? {}
  policies.value = (cfg.policies ?? []).map((p: any): PolicyRow => ({
    name: p.name,
    enabled: p.enabled !== false,
    methods: (p.methods ?? []).join(', '),
    path: p.path,
    key: p.key ?? 'ip',
    requests: p.requests,
    window_secs: p.window_secs ?? 60,
    burst: p.burst ?? null,
    cost: p.cost ?? 1,
    priority: p.priority ?? null,
    missing_identity_fallback: p.missing_identity_fallback ?? 'ip',
    key_ttl_secs: p.key_ttl_secs ?? null,
    scope: p.scope ?? 'node',
    consistency: p.consistency ?? 'strict',
    degraded_policy: p.degraded_policy ?? 'partition_share',
    action: p.action ?? 'block',
    max_keys: p.max_keys ?? null,
  }))
  const id = cfg.identity ?? {}
  identity.value = { api_key_header: id.api_key_header ?? '', api_key_hmac_secret: id.api_key_hmac_secret ?? '' }
  apiKeys.value = (id.api_keys ?? []).map((k: any) => ({ id: k.id, sha256: k.sha256 ?? '', key: '' }))
  jwt.value = {
    algorithm: id.jwt?.algorithm ?? '',
    key: id.jwt?.key ?? '',
    issuer: id.jwt?.issuer ?? '',
    audience: id.jwt?.audience ?? '',
  }
}

// Empty optional fields are left out, so the server applies its defaults.
function payload() {
  const num = (v: number | null) => (typeof v === 'number' && Number.isFinite(v) ? v : undefined)
  const out: any = {
    policies: policies.value.map((p) => ({
      name: p.name.trim(),
      enabled: p.enabled,
      methods: p.methods.split(',').map((m) => m.trim()).filter(Boolean),
      path: p.path.trim(),
      key: p.key,
      requests: num(p.requests),
      window_secs: num(p.window_secs),
      burst: num(p.burst),
      cost: num(p.cost),
      priority: num(p.priority),
      missing_identity_fallback: p.missing_identity_fallback,
      key_ttl_secs: num(p.key_ttl_secs),
      scope: p.scope,
      consistency: p.consistency,
      degraded_policy: p.degraded_policy,
      action: p.action,
      max_keys: num(p.max_keys),
    })),
    identity: {} as any,
  }
  if (identity.value.api_key_header.trim()) out.identity.api_key_header = identity.value.api_key_header.trim()
  const keys = apiKeys.value
    .filter((k) => k.id.trim())
    .map((k) => (k.key ? { id: k.id.trim(), key: k.key } : { id: k.id.trim(), sha256: k.sha256 }))
  if (keys.length) out.identity.api_keys = keys
  if (identity.value.api_key_hmac_secret) out.identity.api_key_hmac_secret = identity.value.api_key_hmac_secret
  if (jwt.value.algorithm) {
    out.identity.jwt = {
      algorithm: jwt.value.algorithm,
      key: jwt.value.key,
      issuer: jwt.value.issuer.trim() || undefined,
      audience: jwt.value.audience.trim() || undefined,
    }
  }
  return out
}

async function saveRateLimits() {
  rlSaving.value = true
  rlMessage.value = ''
  try {
    await ccApi.putRateLimits(rlHost.value, payload())
    rlError.value = false
    rlMessage.value = t('ccProtection.rateLimitsSaved')
    await loadRateLimits()
    rlMessage.value = t('ccProtection.rateLimitsSaved')
  } catch (e: any) {
    rlError.value = true
    rlMessage.value = t('ccProtection.rateLimitsError', { msg: e?.response?.data?.error ?? String(e) })
  } finally {
    rlSaving.value = false
  }
}

onMounted(() => {
  load()
  loadHosts()
})
</script>

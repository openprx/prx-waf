<template>
  <Layout>
    <div class="p-6 max-w-3xl space-y-6">
      <div class="flex items-center justify-between">
        <h2 class="text-xl font-semibold text-gray-800">{{ $t('nav.challenge') }}</h2>
        <select
          :value="editor.siteCode.value"
          @change="onSiteChange(($event.target as HTMLSelectElement).value)"
          class="input text-sm"
        >
          <option value="">{{ $t('ccProtection.selectSite') }}</option>
          <option v-for="h in hosts" :key="h.code" :value="h.code">{{ h.host }} ({{ h.code }})</option>
        </select>
      </div>

      <div v-if="editor.loadError.value" role="alert" class="text-sm text-red-700 bg-red-50 rounded p-3">{{ editor.loadError.value }}</div>
      <div v-if="editor.saveError.value" role="alert" class="text-sm text-red-700 bg-red-50 rounded p-3">{{ editor.saveError.value }}</div>
      <div v-if="editor.receipt.value" role="status" class="text-sm text-green-700 bg-green-50 rounded p-3">
        Saved challenge policy (status: {{ editor.receipt.value.status }})
      </div>

      <div v-if="editor.siteCode.value" class="bg-white rounded-xl shadow-sm p-4 space-y-4">
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <label class="text-sm">
            <span class="block text-xs text-gray-500 mb-1">Difficulty (leading zero bits, 4–24)</span>
            <input v-model.number="editor.draft.value.difficulty" @input="editor.markDirty()" type="number" min="4" max="24" class="input text-sm w-full" />
          </label>
          <label class="text-sm">
            <span class="block text-xs text-gray-500 mb-1">Clearance TTL (secs, 60–604800)</span>
            <input v-model.number="editor.draft.value.clearance_ttl_secs" @input="editor.markDirty()" type="number" min="60" max="604800" class="input text-sm w-full" />
          </label>
          <label class="text-sm">
            <span class="block text-xs text-gray-500 mb-1">IP binding</span>
            <select v-model="editor.draft.value.ip_binding" @change="editor.markDirty()" class="input text-sm w-full">
              <option value="prefix">prefix</option>
              <option value="ip">ip</option>
            </select>
          </label>
          <label class="text-sm">
            <span class="block text-xs text-gray-500 mb-1">Non-interactive policy</span>
            <select v-model="editor.draft.value.non_interactive" @change="editor.markDirty()" class="input text-sm w-full">
              <option value="block">block</option>
              <option value="too_many_requests">too_many_requests</option>
              <option value="log">log</option>
            </select>
          </label>
          <label v-if="editor.draft.value.ip_binding === 'prefix'" class="text-sm">
            <span class="block text-xs text-gray-500 mb-1">IPv4 prefix bits (8–32)</span>
            <input v-model.number="editor.draft.value.ipv4_prefix" @input="editor.markDirty()" type="number" min="8" max="32" class="input text-sm w-full" />
          </label>
          <label v-if="editor.draft.value.ip_binding === 'prefix'" class="text-sm">
            <span class="block text-xs text-gray-500 mb-1">IPv6 prefix bits (16–128)</span>
            <input v-model.number="editor.draft.value.ipv6_prefix" @input="editor.markDirty()" type="number" min="16" max="128" class="input text-sm w-full" />
          </label>
        </div>

        <label class="block text-sm">
          <span class="block text-xs text-gray-500 mb-1">API path prefixes (one per line, starting with /)</span>
          <textarea
            v-model="editor.draft.value.api_path_prefixes_text"
            @input="editor.markDirty()"
            rows="3"
            placeholder="/api/&#10;/webhooks/"
            class="input text-sm w-full font-mono"
          />
        </label>

        <button
          @click="save"
          :disabled="editor.loading.value || !!editor.loadError.value || editor.saving.value"
          class="btn-primary text-sm disabled:opacity-50"
        >{{ $t('common.save') }}</button>
      </div>

      <div v-if="stats" class="bg-white rounded-xl shadow-sm p-4">
        <h3 class="text-sm font-semibold text-gray-700 mb-2">Live Challenge Counters</h3>
        <pre class="text-xs bg-gray-50 rounded p-3 overflow-x-auto">{{ JSON.stringify(stats, null, 2) }}</pre>
      </div>
    </div>
  </Layout>
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted } from 'vue'
import Layout from '../components/Layout.vue'
import { hostsApi, challengeApi } from '../api'
import { useSiteEditor } from '../composables/useSiteEditor'

interface ChallengeDraft {
  difficulty: number
  clearance_ttl_secs: number
  ip_binding: 'ip' | 'prefix'
  ipv4_prefix: number
  ipv6_prefix: number
  non_interactive: 'block' | 'log' | 'too_many_requests'
  api_path_prefixes_text: string
}

const hosts = ref<any[]>([])
const stats = ref<any>(null)
const editor = useSiteEditor<ChallengeDraft>(() => ({
  difficulty: 16,
  clearance_ttl_secs: 3600,
  ip_binding: 'prefix',
  ipv4_prefix: 24,
  ipv6_prefix: 64,
  non_interactive: 'block',
  api_path_prefixes_text: '',
}))

async function loadHosts() {
  try {
    const resp = await hostsApi.list()
    hosts.value = resp.data?.data ?? []
  } catch (_) {}
}

async function onSiteChange(code: string) {
  stats.value = null
  const ok = await editor.selectSite(code, async (hostCode, signal) => {
    const resp = await challengeApi.get(hostCode, signal)
    const d = resp.data?.data ?? {}
    const cfg = d.challenge ?? {}
    const prefixes: string[] = Array.isArray(cfg.api_path_prefixes) ? cfg.api_path_prefixes : []
    return {
      data: {
        difficulty: cfg.difficulty ?? 16,
        clearance_ttl_secs: cfg.clearance_ttl_secs ?? 3600,
        ip_binding: cfg.ip_binding === 'ip' ? 'ip' : 'prefix',
        ipv4_prefix: cfg.ipv4_prefix ?? 24,
        ipv6_prefix: cfg.ipv6_prefix ?? 64,
        non_interactive:
          cfg.non_interactive === 'log' || cfg.non_interactive === 'too_many_requests'
            ? cfg.non_interactive
            : 'block',
        api_path_prefixes_text: prefixes.join('\n'),
      },
      version: typeof d.version === 'number' ? d.version : null,
    }
  })
  if (ok && code) {
    try {
      const sResp = await challengeApi.stats(code)
      stats.value = sResp.data?.data?.stats ?? sResp.data?.data ?? null
    } catch (_) {}
  }
}

async function save() {
  await editor.submit(async (hostCode, draft, expectedVersion) => {
    const prefixes = draft.api_path_prefixes_text
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0)
    const payload: Record<string, any> = {
      difficulty: draft.difficulty,
      clearance_ttl_secs: draft.clearance_ttl_secs,
      ip_binding: draft.ip_binding,
      ipv4_prefix: draft.ipv4_prefix,
      ipv6_prefix: draft.ipv6_prefix,
      non_interactive: draft.non_interactive,
      api_path_prefixes: prefixes,
    }
    if (expectedVersion !== null) payload.expected_version = expectedVersion
    return challengeApi.put(hostCode, payload)
  })
}

onMounted(loadHosts)
onUnmounted(() => editor.dispose())
</script>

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
          <label class="flex items-center gap-2 text-sm">
            <input type="checkbox" v-model="editor.draft.value.enabled" @change="editor.markDirty()" />
            Enabled
          </label>
          <label class="text-sm">
            <span class="block text-xs text-gray-500 mb-1">Difficulty (leading zero bits)</span>
            <input v-model.number="editor.draft.value.difficulty" @input="editor.markDirty()" type="number" min="1" max="24" class="input text-sm w-full" />
          </label>
          <label class="text-sm">
            <span class="block text-xs text-gray-500 mb-1">Cookie TTL (secs)</span>
            <input v-model.number="editor.draft.value.cookie_ttl_secs" @input="editor.markDirty()" type="number" min="60" class="input text-sm w-full" />
          </label>
          <label class="text-sm">
            <span class="block text-xs text-gray-500 mb-1">Non-browser policy</span>
            <select v-model="editor.draft.value.non_browser_action" @change="editor.markDirty()" class="input text-sm w-full">
              <option value="block">block</option>
              <option value="rate_limit">rate_limit</option>
              <option value="log">log</option>
            </select>
          </label>
        </div>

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
  enabled: boolean
  difficulty: number
  cookie_ttl_secs: number
  non_browser_action: string
}

const hosts = ref<any[]>([])
const stats = ref<any>(null)
const editor = useSiteEditor<ChallengeDraft>(() => ({
  enabled: false,
  difficulty: 16,
  cookie_ttl_secs: 1800,
  non_browser_action: 'block',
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
    return {
      data: {
        enabled: Boolean(d.enabled),
        difficulty: d.difficulty ?? 16,
        cookie_ttl_secs: d.cookie_ttl_secs ?? 1800,
        non_browser_action: d.non_browser_action ?? 'block',
      },
      version: typeof d.version === 'number' ? d.version : null,
    }
  })
  if (ok && code) {
    try {
      const sResp = await challengeApi.stats(code)
      stats.value = sResp.data?.data ?? null
    } catch (_) {}
  }
}

async function save() {
  await editor.submit(async (hostCode, draft, expectedVersion) => {
    const payload: Record<string, any> = { ...draft }
    if (expectedVersion !== null) payload.expected_version = expectedVersion
    return challengeApi.put(hostCode, payload)
  })
}

onMounted(loadHosts)
onUnmounted(() => editor.dispose())
</script>

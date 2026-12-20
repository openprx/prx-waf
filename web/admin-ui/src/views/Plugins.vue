<template>
  <Layout>
    <div class="p-6 space-y-6">
      <div class="flex items-center justify-between">
        <h2 class="text-xl font-semibold text-gray-800">{{ $t('nav.plugins') }}</h2>
        <button @click="load" class="btn-secondary text-sm">{{ $t('common.refresh') }}</button>
      </div>

      <div v-if="notice" role="status" class="text-sm text-green-700 bg-green-50 rounded p-3">{{ notice }}</div>
      <div v-if="error" role="alert" class="text-sm text-red-700 bg-red-50 rounded p-3">{{ error }}</div>

      <div v-if="auth.can('system.admin')" class="bg-white rounded-xl shadow-sm p-4 space-y-3">
        <h3 class="text-sm font-semibold text-gray-700">{{ $t('plugins.uploadTitle') }}</h3>
        <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input v-model="form.name" placeholder="Plugin name" class="input text-sm" />
          <input v-model="form.version" placeholder="1.0.0" class="input text-sm" />
          <select v-model="form.failure_policy" class="input text-sm">
            <option value="fail_open">fail_open</option>
            <option value="fail_closed">fail_closed</option>
          </select>
          <input v-model="form.host_codes_text" placeholder="Bound host codes (comma separated, empty=all)" class="input text-sm md:col-span-2" />
          <input v-model.number="form.max_exec_ms" type="number" min="1" max="500" placeholder="max_exec_ms" class="input text-sm" />
        </div>
        <textarea v-model="form.wasm_base64" rows="2" placeholder="Base64-encoded .wasm module" class="input text-xs font-mono w-full" />
        <button @click="upload" :disabled="busy" class="btn-primary text-sm">{{ $t('plugins.upload') }}</button>
      </div>

      <div class="bg-white rounded-xl shadow-sm p-4">
        <div v-if="plugins.length" class="space-y-3">
          <div v-for="p in plugins" :key="p.id" class="border rounded-lg p-3 flex flex-wrap items-center justify-between gap-3">
            <div>
              <div class="font-medium text-sm text-gray-800">
                {{ p.name }} <span class="text-xs text-gray-500">v{{ p.version }} (rev {{ p.revision }})</span>
                <span :class="p.enabled ? 'bg-green-100 text-green-800' : 'bg-gray-100 text-gray-600'" class="ml-2 px-2 py-0.5 rounded text-xs">
                  {{ p.enabled ? 'enabled' : 'disabled' }}
                </span>
              </div>
              <div class="text-xs text-gray-500 mt-1 font-mono">
                policy={{ p.failure_policy }} | exec={{ p.max_exec_ms }}ms | sites={{ (p.host_codes || []).join(',') || '*' }} | calls={{ p.stats?.invocations ?? 0 }} blocks={{ p.stats?.blocks ?? 0 }} errors={{ p.stats?.errors ?? 0 }}
              </div>
            </div>
            <div v-if="auth.can('system.admin')" class="flex gap-2">
              <button v-if="!p.enabled" @click="toggle(p.id, true)" class="btn-secondary text-xs">Enable</button>
              <button v-else @click="toggle(p.id, false)" class="btn-secondary text-xs">Disable</button>
              <button @click="remove(p.id)" class="btn-danger text-xs">{{ $t('common.delete') }}</button>
            </div>
          </div>
        </div>
        <p v-else class="text-sm text-gray-400">{{ $t('common.noData') }}</p>
      </div>
    </div>
  </Layout>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import Layout from '../components/Layout.vue'
import { pluginsApi } from '../api'
import { useAuthStore } from '../stores/auth'

const auth = useAuthStore()
const plugins = ref<any[]>([])
const busy = ref(false)
const notice = ref('')
const error = ref('')
const form = ref({
  name: '',
  version: '1.0.0',
  failure_policy: 'fail_open' as 'fail_open' | 'fail_closed',
  host_codes_text: '',
  max_exec_ms: 50,
  wasm_base64: '',
})

async function load() {
  error.value = ''
  try {
    const resp = await pluginsApi.list()
    plugins.value = resp.data?.data ?? []
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Failed to load plugins'
  }
}

async function upload() {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    const host_codes = form.value.host_codes_text
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
    await pluginsApi.upload({
      name: form.value.name,
      version: form.value.version,
      failure_policy: form.value.failure_policy,
      host_codes,
      max_exec_ms: form.value.max_exec_ms,
      wasm_base64: form.value.wasm_base64.trim(),
      enabled: true,
    })
    notice.value = `Uploaded and compiled plugin ${form.value.name}`
    form.value.name = ''
    form.value.wasm_base64 = ''
    await load()
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Upload failed'
  } finally {
    busy.value = false
  }
}

async function toggle(id: string, enable: boolean) {
  try {
    if (enable) await pluginsApi.enable(id)
    else await pluginsApi.disable(id)
    await load()
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Toggle failed'
  }
}

async function remove(id: string) {
  try {
    await pluginsApi.delete(id)
    await load()
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Delete failed'
  }
}

onMounted(load)
</script>

<template>
  <Layout>
    <div class="p-6 space-y-6">
      <div class="flex items-center justify-between">
        <h2 class="text-xl font-semibold text-gray-800">{{ $t('nav.tunnels') }}</h2>
        <button @click="load" class="btn-secondary text-sm">{{ $t('common.refresh') }}</button>
      </div>

      <div v-if="createdToken" role="status" class="text-sm text-amber-900 bg-amber-50 border border-amber-200 rounded p-3 space-y-1">
        <p class="font-medium">Connector Bearer Token (shown once):</p>
        <code class="block text-xs font-mono bg-white p-2 rounded break-all select-all">{{ createdToken }}</code>
      </div>
      <div v-if="error" role="alert" class="text-sm text-red-700 bg-red-50 rounded p-3">{{ error }}</div>

      <div v-if="auth.can('system.admin')" class="bg-white rounded-xl shadow-sm p-4 space-y-3">
        <h3 class="text-sm font-semibold text-gray-700">{{ $t('tunnels.createTitle') }}</h3>
        <div class="grid grid-cols-1 md:grid-cols-4 gap-3">
          <input v-model="form.name" placeholder="Tunnel name" class="input text-sm" />
          <input v-model="form.host_code" placeholder="Bound host_code" class="input text-sm" />
          <input v-model="form.target_host" placeholder="127.0.0.1" class="input text-sm" />
          <input v-model.number="form.target_port" type="number" min="1" max="65535" placeholder="8080" class="input text-sm" />
        </div>
        <button @click="create" :disabled="busy" class="btn-primary text-sm">{{ $t('tunnels.create') }}</button>
      </div>

      <div class="bg-white rounded-xl shadow-sm p-4">
        <div v-if="tunnels.length" class="space-y-3">
          <div v-for="item in tunnels" :key="item.id" class="border rounded-lg p-3 flex flex-wrap items-center justify-between gap-3">
            <div>
              <div class="text-sm font-medium text-gray-800">
                {{ item.name }}
                <span :class="item.connected ? 'bg-green-100 text-green-800' : 'bg-gray-100 text-gray-600'" class="ml-2 px-2 py-0.5 rounded text-xs">
                  {{ item.connected ? 'connected' : 'disconnected' }}
                </span>
                <span v-if="item.revoked" class="ml-1 px-2 py-0.5 rounded text-xs bg-red-100 text-red-800">revoked</span>
              </div>
              <div class="text-xs text-gray-500 mt-1 font-mono">
                site={{ item.host_code || '-' }} | upstream={{ item.target_host }}:{{ item.target_port }} | active_streams={{ item.active_streams }}/{{ item.max_concurrent_streams }}
              </div>
            </div>
            <div v-if="auth.can('system.admin')" class="flex gap-2">
              <button v-if="!item.enabled && !item.revoked" @click="toggle(item.id, true)" class="btn-secondary text-xs">Enable</button>
              <button v-if="item.enabled && !item.revoked" @click="toggle(item.id, false)" class="btn-secondary text-xs">Disable</button>
              <button v-if="!item.revoked" @click="revoke(item.id)" class="btn-danger text-xs">Revoke</button>
              <button @click="remove(item.id)" class="btn-danger text-xs">{{ $t('common.delete') }}</button>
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
import { tunnelsApi } from '../api'
import { useAuthStore } from '../stores/auth'

const auth = useAuthStore()
const tunnels = ref<any[]>([])
const busy = ref(false)
const createdToken = ref('')
const error = ref('')
const form = ref({
  name: '',
  host_code: '',
  target_host: '127.0.0.1',
  target_port: 8080,
})

async function load() {
  error.value = ''
  try {
    const resp = await tunnelsApi.list()
    tunnels.value = resp.data?.data ?? []
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Failed to load tunnels'
  }
}

async function create() {
  busy.value = true
  error.value = ''
  createdToken.value = ''
  try {
    const resp = await tunnelsApi.create({
      name: form.value.name,
      host_code: form.value.host_code.trim() || undefined,
      target_host: form.value.target_host,
      target_port: form.value.target_port,
    })
    createdToken.value = resp.data?.data?.token ?? ''
    form.value.name = ''
    await load()
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Create failed'
  } finally {
    busy.value = false
  }
}

async function toggle(id: string, enable: boolean) {
  try {
    if (enable) await tunnelsApi.enable(id)
    else await tunnelsApi.disable(id)
    await load()
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Action failed'
  }
}

async function revoke(id: string) {
  try {
    await tunnelsApi.revoke(id, 'operator_revoked')
    await load()
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Revoke failed'
  }
}

async function remove(id: string) {
  try {
    await tunnelsApi.delete(id)
    await load()
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Delete failed'
  }
}

onMounted(load)
</script>

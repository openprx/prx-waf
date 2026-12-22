<template>
  <Layout>
    <div class="p-6 space-y-6">
      <div class="flex items-center justify-between">
        <h2 class="text-xl font-semibold text-gray-800">{{ $t('nav.rulePacks') }}</h2>
        <div class="flex gap-2">
          <button @click="load" class="btn-secondary text-sm">{{ $t('common.refresh') }}</button>
          <button v-if="auth.can('system_admin')" @click="rollbackPack" :disabled="busy" class="btn-danger text-sm">
            {{ $t('rulePacks.rollback') }}
          </button>
        </div>
      </div>

      <div v-if="notice" role="status" class="text-sm text-green-700 bg-green-50 rounded p-3">{{ notice }}</div>
      <div v-if="error" role="alert" class="text-sm text-red-700 bg-red-50 rounded p-3">{{ error }}</div>

      <div class="bg-white rounded-xl shadow-sm p-4">
        <h3 class="text-sm font-semibold text-gray-700 mb-3">{{ $t('rulePacks.installed') }}</h3>
        <div v-if="packs.length" class="overflow-x-auto">
          <table class="w-full text-sm">
            <thead>
              <tr class="text-left text-xs text-gray-500 border-b">
                <th class="py-2 pr-4">Version</th>
                <th class="py-2 pr-4">Digest</th>
                <th class="py-2 pr-4">Status</th>
                <th class="py-2">Actions</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="p in packs" :key="p.digest" class="border-b last:border-0">
                <td class="py-2 pr-4 font-medium">{{ p.version || p.name || '-' }}</td>
                <td class="py-2 pr-4 font-mono text-xs">{{ (p.digest || '').slice(0, 16) }}</td>
                <td class="py-2 pr-4">
                  <span v-if="p.active" class="px-2 py-0.5 rounded text-xs bg-green-100 text-green-800">active</span>
                  <span v-else-if="p.canary" class="px-2 py-0.5 rounded text-xs bg-amber-100 text-amber-800">canary</span>
                  <span v-else class="px-2 py-0.5 rounded text-xs bg-gray-100 text-gray-600">{{ p.state || 'staged' }}</span>
                </td>
                <td class="py-2 space-x-2">
                  <button v-if="auth.can('system_admin') && !p.active" @click="approve(p.digest)" class="text-xs text-blue-600 hover:underline">
                    {{ $t('rulePacks.approve') }}
                  </button>
                  <button v-if="auth.can('system_admin') && p.canary" @click="promoteCanary" class="text-xs text-green-700 hover:underline">
                    {{ $t('rulePacks.activate') }}
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="text-sm text-gray-400">{{ $t('common.noData') }}</p>
      </div>

      <div class="bg-white rounded-xl shadow-sm p-4">
        <h3 class="text-sm font-semibold text-gray-700 mb-3">{{ $t('rulePacks.sources') }}</h3>
        <div v-if="sources.length" class="space-y-2">
          <div v-for="s in sources" :key="s.id || s.name" class="flex items-center justify-between text-sm bg-gray-50 rounded px-3 py-2">
            <div>
              <span class="font-medium">{{ s.name || s.id }}</span>
              <span class="text-xs text-gray-500 ml-2 font-mono">{{ s.url }}</span>
            </div>
            <button v-if="auth.can('system_admin')" @click="removeSource(s.name || s.id)" class="text-xs text-red-600 hover:underline">
              {{ $t('common.delete') }}
            </button>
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
import { rulePacksApi } from '../api'
import { useAuthStore } from '../stores/auth'

const auth = useAuthStore()
const packs = ref<any[]>([])
const sources = ref<any[]>([])
const busy = ref(false)
const notice = ref('')
const error = ref('')

async function load() {
  error.value = ''
  try {
    const [pResp, sResp] = await Promise.all([rulePacksApi.list(), rulePacksApi.listSources()])
    const pData = pResp.data?.data
    if (Array.isArray(pData)) {
      packs.value = pData
    } else if (Array.isArray(pData?.installed)) {
      const activeDigest = pData?.active?.digest
      const canaryDigest = pData?.canary?.digest
      packs.value = pData.installed.map((item: any) => ({
        ...item,
        active: item.digest === activeDigest,
        canary: item.digest === canaryDigest,
      }))
    } else if (Array.isArray(pData?.packs)) {
      packs.value = pData.packs
    } else if (pData?.active) {
      packs.value = [{ ...pData.active, active: true }]
    } else {
      packs.value = []
    }
    const sData = sResp.data?.data
    sources.value = Array.isArray(sData) ? sData : (sData?.sources ?? [])
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Failed to load rule packs'
  }
}

async function approve(digest: string) {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    await rulePacksApi.approve(digest)
    notice.value = `Approved ${digest.slice(0, 12)}`
    await load()
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Approval failed'
  } finally {
    busy.value = false
  }
}

async function promoteCanary() {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    await rulePacksApi.promoteCanary()
    notice.value = 'Promoted canary rule pack'
    await load()
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Promotion failed'
  } finally {
    busy.value = false
  }
}

async function rollbackPack() {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    await rulePacksApi.rollback()
    notice.value = 'Rolled back to previous rule pack'
    await load()
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Rollback failed'
  } finally {
    busy.value = false
  }
}

async function removeSource(id: string) {
  try {
    await rulePacksApi.removeSource(id)
    await load()
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Delete failed'
  }
}

onMounted(load)
</script>

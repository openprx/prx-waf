<template>
  <Layout>
    <div class="p-6 space-y-6">
      <div class="flex items-center justify-between">
        <h2 class="text-xl font-semibold text-gray-800">{{ $t('nav.operations') }}</h2>
        <button @click="load" class="btn-secondary text-sm">{{ $t('common.refresh') }}</button>
      </div>

      <div v-if="error" role="alert" class="text-sm text-red-700 bg-red-50 rounded p-3">{{ error }}</div>

      <div class="bg-white rounded-xl shadow-sm p-4">
        <div v-if="operations.length" class="overflow-x-auto">
          <table class="w-full text-sm">
            <thead>
              <tr class="text-left text-xs text-gray-500 border-b">
                <th class="py-2 pr-3">Operation</th>
                <th class="py-2 pr-3">Resource</th>
                <th class="py-2 pr-3">Action</th>
                <th class="py-2 pr-3">Status</th>
                <th class="py-2 pr-3">Stages</th>
                <th class="py-2">Reason</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="op in operations" :key="op.operation_id" class="border-b last:border-0">
                <td class="py-2 pr-3 font-mono text-xs">{{ (op.operation_id || '').slice(0, 8) }}</td>
                <td class="py-2 pr-3 font-mono text-xs">{{ op.resource_kind }}:{{ op.resource_id }}</td>
                <td class="py-2 pr-3">{{ op.action }}</td>
                <td class="py-2 pr-3">
                  <span :class="badgeClass(op.status)" class="px-2 py-0.5 rounded text-xs font-medium">{{ op.status }}</span>
                </td>
                <td class="py-2 pr-3 text-xs font-mono">
                  saved={{ op.saved }} persisted={{ op.persisted }} applied={{ op.applied }} served={{ op.served }} shadowed={{ op.shadowed }}
                </td>
                <td class="py-2 text-xs text-gray-600">{{ op.reason || '-' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="text-sm text-gray-400">{{ $t('common.noData') }}</p>
      </div>
    </div>
  </Layout>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import Layout from '../components/Layout.vue'
import { operationsApi } from '../api'

const operations = ref<any[]>([])
const error = ref('')

function badgeClass(status: string): string {
  if (status === 'served' || status === 'applied') return 'bg-green-100 text-green-800'
  if (status === 'shadowed' || status === 'degraded' || status === 'pending') return 'bg-amber-100 text-amber-800'
  if (status === 'failed') return 'bg-red-100 text-red-800'
  return 'bg-gray-100 text-gray-700'
}

async function load() {
  error.value = ''
  try {
    const resp = await operationsApi.list({ limit: 50 })
    operations.value = resp.data?.data ?? []
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Failed to load operations'
  }
}

onMounted(load)
</script>

<template>
  <Layout>
    <div class="p-6 space-y-6">
      <div class="flex items-center justify-between">
        <h2 class="text-xl font-semibold text-gray-800">{{ $t('nav.tenants') }}</h2>
        <div class="flex gap-2">
          <button @click="checkMigration" class="btn-secondary text-sm">Migration Check</button>
          <button @click="load" class="btn-secondary text-sm">{{ $t('common.refresh') }}</button>
        </div>
      </div>

      <div v-if="notice" role="status" class="text-sm text-green-700 bg-green-50 rounded p-3">{{ notice }}</div>
      <div v-if="error" role="alert" class="text-sm text-red-700 bg-red-50 rounded p-3">{{ error }}</div>
      <pre v-if="migrationReport" class="text-xs bg-gray-900 text-gray-100 rounded-lg p-3 overflow-x-auto">{{ JSON.stringify(migrationReport, null, 2) }}</pre>

      <div class="bg-white rounded-xl shadow-sm p-4 space-y-3">
        <h3 class="text-sm font-semibold text-gray-700">{{ $t('tenants.createTitle') }}</h3>
        <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input v-model="form.slug" placeholder="tenant-slug" class="input text-sm" />
          <input v-model="form.name" placeholder="Tenant Name" class="input text-sm" />
          <input v-model.number="form.max_sites" type="number" min="1" max="100000" placeholder="max_sites" class="input text-sm" />
        </div>
        <button @click="create" :disabled="busy" class="btn-primary text-sm">{{ $t('tenants.create') }}</button>
      </div>

      <div class="bg-white rounded-xl shadow-sm p-4">
        <div v-if="tenants.length" class="space-y-2">
          <div v-for="tItem in tenants" :key="tItem.id" class="border rounded-lg p-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <div class="text-sm font-medium">{{ tItem.name }} <span class="font-mono text-xs text-gray-500">({{ tItem.slug }})</span></div>
              <div class="text-xs text-gray-500 font-mono">
                status={{ tItem.status }} | max_sites={{ tItem.max_sites }} | max_plugins={{ tItem.max_plugins }} | max_tunnels={{ tItem.max_tunnels }} | v{{ tItem.version }}
              </div>
            </div>
            <div class="flex items-center gap-2">
              <input
                v-model.number="editMaxSites[tItem.id]"
                type="number"
                min="1"
                max="100000"
                class="input text-xs w-24"
                :aria-label="`max_sites for ${tItem.slug}`"
              />
              <button @click="saveMaxSites(tItem)" :disabled="busy" class="btn-secondary text-xs">{{ $t('common.save') }}</button>
              <button v-if="tItem.slug !== 'default'" @click="remove(tItem.id)" class="btn-danger text-xs">{{ $t('common.delete') }}</button>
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
import { tenantsApi } from '../api'

const tenants = ref<any[]>([])
const editMaxSites = ref<Record<string, number>>({})
const migrationReport = ref<any>(null)
const busy = ref(false)
const notice = ref('')
const error = ref('')
const form = ref({ slug: '', name: '', max_sites: 50 })

async function load() {
  error.value = ''
  try {
    const resp = await tenantsApi.list()
    const rows = resp.data?.data ?? []
    tenants.value = rows
    const nextEdits: Record<string, number> = {}
    for (const row of rows) {
      nextEdits[row.id] = row.max_sites
    }
    editMaxSites.value = nextEdits
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Failed to load tenants'
  }
}

async function create() {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    const payload = {
      slug: form.value.slug,
      name: form.value.name,
      max_sites: Number(form.value.max_sites),
    }
    const resp = await tenantsApi.create(payload)
    const created = resp.data?.data
    notice.value = `Created tenant ${created?.slug ?? payload.slug} (max_sites=${created?.max_sites ?? payload.max_sites})`
    form.value = { slug: '', name: '', max_sites: 50 }
    await load()
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Create failed'
  } finally {
    busy.value = false
  }
}

async function saveMaxSites(tItem: any) {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    const maxSites = Number(editMaxSites.value[tItem.id])
    const resp = await tenantsApi.update(tItem.id, {
      max_sites: maxSites,
      expected_version: tItem.version,
    })
    const updated = resp.data?.data
    notice.value = `Updated tenant ${tItem.slug} (max_sites=${updated?.max_sites ?? maxSites})`
    await load()
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Update failed'
  } finally {
    busy.value = false
  }
}

async function checkMigration() {
  try {
    const resp = await tenantsApi.migrationCheck()
    migrationReport.value = resp.data?.data ?? resp.data
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Migration check failed'
  }
}

async function remove(id: string) {
  try {
    await tenantsApi.delete(id)
    await load()
  } catch (e: any) {
    error.value = e?.response?.data?.error || e?.message || 'Delete failed'
  }
}

onMounted(load)
</script>

<template>
  <Layout>
    <div class="p-6">
      <h2 class="text-xl font-semibold text-gray-800 mb-6">{{ $t('settings.title') }}</h2>

      <!-- Status card -->
      <div class="bg-white rounded-xl shadow-sm p-4 mb-6">
        <h3 class="text-sm font-semibold text-gray-700 mb-3">{{ $t('settings.systemStatus') }}</h3>
        <div v-if="status" class="grid grid-cols-2 gap-4 text-sm">
          <div>
            <p class="text-gray-500">{{ $t('settings.version') }}</p>
            <p class="font-medium">{{ status.version }}</p>
          </div>
          <div>
            <p class="text-gray-500">{{ $t('settings.activeHosts') }}</p>
            <p class="font-medium">{{ status.hosts }}</p>
          </div>
          <div>
            <p class="text-gray-500">{{ $t('settings.totalRequests') }}</p>
            <p class="font-medium">{{ status.total_requests }}</p>
          </div>
          <div>
            <p class="text-gray-500">{{ $t('settings.rules') }}</p>
            <p class="font-medium">
              {{ $t('settings.ruleCounts', { ips: status.rules?.allow_ips + status.rules?.block_ips, urls: status.rules?.allow_urls + status.rules?.block_urls }) }}
            </p>
          </div>
        </div>
        <div class="mt-4 flex gap-3">
          <button @click="loadStatus" class="btn-secondary text-sm">{{ $t('common.refresh') }}</button>
          <button @click="reloadRules" class="btn-primary text-sm">{{ $t('settings.reloadRules') }}</button>
        </div>
      </div>

      <!-- Feature status: what is in the code but does not act on traffic -->
      <div class="bg-white rounded-xl shadow-sm p-4 mb-6">
        <h3 class="text-sm font-semibold text-gray-700 mb-1">{{ $t('settings.featureStatus') }}</h3>
        <p class="text-xs text-gray-500 mb-3">{{ $t('settings.featureStatusIntro') }}</p>
        <p v-if="featuresError" class="text-sm text-red-600">{{ $t('settings.featureStatusError') }}</p>
        <ul v-else class="divide-y divide-gray-100 text-sm">
          <li v-for="f in features" :key="f.key" class="py-2">
            <div class="flex flex-wrap items-center gap-2">
              <span class="font-medium text-gray-800">{{ featureText(f, 'name') }}</span>
              <span class="px-2 py-0.5 rounded text-xs bg-amber-100 text-amber-800">
                {{ f.state === 'experimental' ? $t('settings.stateExperimental') : $t('settings.stateNotImplemented') }}
              </span>
              <span class="px-2 py-0.5 rounded text-xs" :class="f.applied_to_traffic ? 'bg-red-100 text-red-700' : 'bg-gray-100 text-gray-600'">
                {{ f.applied_to_traffic ? $t('settings.affectsTraffic') : $t('settings.noTrafficEffect') }}
              </span>
            </div>
            <p class="text-gray-600 mt-1">{{ featureText(f, 'summary') }}</p>
            <p class="text-gray-500 text-xs mt-1">{{ featureText(f, 'next') }}</p>
          </li>
        </ul>
      </div>

      <!-- Info -->
      <div class="bg-white rounded-xl shadow-sm p-4">
        <h3 class="text-sm font-semibold text-gray-700 mb-3">{{ $t('settings.configuration') }}</h3>
        <div class="space-y-2 text-sm text-gray-600">
          <p>{{ $t('settings.apiEndpoint') }}: <code class="bg-gray-100 px-1 rounded">http://&lt;host&gt;:9527</code></p>
          <p>{{ $t('settings.adminUi') }}: <code class="bg-gray-100 px-1 rounded">http://&lt;host&gt;:9527/ui/</code></p>
          <p>{{ $t('settings.wsEvents') }}: <code class="bg-gray-100 px-1 rounded">ws://&lt;host&gt;:9527/ws/events?token=JWT</code></p>
          <p>{{ $t('settings.wsLogs') }}: <code class="bg-gray-100 px-1 rounded">ws://&lt;host&gt;:9527/ws/logs?token=JWT</code></p>
          <i18n-t keypath="settings.productionHint" tag="p" class="text-xs text-gray-400 mt-3">
            <template #jwt><code class="bg-gray-100 px-1 rounded">JWT_SECRET</code></template>
            <template #master><code class="bg-gray-100 px-1 rounded">MASTER_KEY</code></template>
          </i18n-t>
        </div>
      </div>
    </div>
  </Layout>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { systemApi, type FeatureStatus } from '../api'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'

const { t, te } = useI18n()
const status = ref<any>(null)
const features = ref<FeatureStatus[]>([])
const featuresError = ref(false)

// The server text is English; a translation keyed by the feature's key is
// shown when the locale has one.
function featureText(f: FeatureStatus, part: 'name' | 'summary' | 'next'): string {
  const key = `settings.features.${f.key}.${part}`
  if (te(key)) return t(key)
  return part === 'name' ? f.name : part === 'summary' ? f.summary : f.next_step
}

async function loadFeatures() {
  try {
    const r = await systemApi.features()
    features.value = r.data.data ?? []
    featuresError.value = false
  } catch {
    featuresError.value = true
  }
}

async function loadStatus() {
  const r = await systemApi.status()
  status.value = r.data.data
}

async function reloadRules() {
  await systemApi.reload()
  alert(t('settings.rulesReloaded'))
}

onMounted(() => {
  loadStatus()
  loadFeatures()
})
</script>

<style scoped>
.btn-primary { @apply bg-blue-600 text-white px-4 py-2 rounded-md text-sm font-medium hover:bg-blue-700; }
.btn-secondary { @apply bg-white text-gray-700 border border-gray-300 px-4 py-2 rounded-md text-sm font-medium hover:bg-gray-50; }
</style>

<!--
  Interactive challenge settings of one site (B07): what a custom rule with
  action "challenge" does on that site. Read and written through
  GET/PUT /api/challenge/{host_code}; a save applies to the live site at once.
-->
<template>
  <div class="card mt-6">
    <h3 class="text-lg font-semibold text-gray-900">{{ $t('challenge.title') }}</h3>
    <p class="text-sm text-gray-500 mt-1 mb-4">{{ $t('challenge.intro') }}</p>

    <div class="mb-4">
      <label class="label">{{ $t('challenge.site') }}</label>
      <select v-model="hostCode" class="input" @change="load">
        <option value="">{{ $t('challenge.selectSite') }}</option>
        <option v-for="h in hosts" :key="h.code" :value="h.code">{{ h.host }}:{{ h.port }}</option>
      </select>
    </div>

    <div v-if="hostCode && form" class="grid grid-cols-1 md:grid-cols-2 gap-4">
      <div>
        <label class="label">{{ $t('challenge.difficulty') }}</label>
        <input v-model.number="form.difficulty" type="number" min="4" max="24" class="input" />
        <p class="text-xs text-gray-500 mt-1">{{ $t('challenge.difficultyHelp') }}</p>
      </div>
      <div>
        <label class="label">{{ $t('challenge.ttl') }}</label>
        <input v-model.number="form.clearance_ttl_secs" type="number" min="60" max="604800" class="input" />
      </div>
      <div>
        <label class="label">{{ $t('challenge.binding') }}</label>
        <select v-model="form.ip_binding" class="input">
          <option value="prefix">{{ $t('challenge.bindingPrefix') }}</option>
          <option value="ip">{{ $t('challenge.bindingIp') }}</option>
        </select>
      </div>
      <div v-if="form.ip_binding === 'prefix'" class="grid grid-cols-2 gap-2">
        <div>
          <label class="label">{{ $t('challenge.ipv4Prefix') }}</label>
          <input v-model.number="form.ipv4_prefix" type="number" min="8" max="32" class="input" />
        </div>
        <div>
          <label class="label">{{ $t('challenge.ipv6Prefix') }}</label>
          <input v-model.number="form.ipv6_prefix" type="number" min="16" max="128" class="input" />
        </div>
      </div>
      <div>
        <label class="label">{{ $t('challenge.nonInteractive') }}</label>
        <select v-model="form.non_interactive" class="input">
          <option value="block">{{ $t('challenge.policyBlock') }}</option>
          <option value="too_many_requests">{{ $t('challenge.policy429') }}</option>
          <option value="log">{{ $t('challenge.policyLog') }}</option>
        </select>
        <p class="text-xs text-gray-500 mt-1">{{ $t('challenge.nonInteractiveHelp') }}</p>
      </div>
      <div>
        <label class="label">{{ $t('challenge.apiPrefixes') }}</label>
        <textarea v-model="prefixes" rows="3" class="input font-mono text-xs" placeholder="/api/"></textarea>
      </div>
      <div class="md:col-span-2 flex items-center gap-3">
        <button class="btn-primary" :disabled="saving" @click="save">{{ $t('challenge.save') }}</button>
        <span v-if="message" class="text-sm text-green-700">{{ message }}</span>
        <span v-if="error" class="text-sm text-red-700">{{ error }}</span>
      </div>
      <p v-if="secretConfigured === false" class="md:col-span-2 text-xs text-amber-700 bg-amber-50 rounded p-2">
        {{ $t('challenge.noSecret') }}
      </p>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { challengeApi, hostsApi } from '../api'

interface ChallengeForm {
  difficulty: number
  clearance_ttl_secs: number
  ip_binding: 'ip' | 'prefix'
  ipv4_prefix: number
  ipv6_prefix: number
  non_interactive: 'block' | 'log' | 'too_many_requests'
  api_path_prefixes: string[]
}

const { t } = useI18n()
const hosts = ref<any[]>([])
const hostCode = ref('')
const form = ref<ChallengeForm | null>(null)
const prefixes = ref('')
const secretConfigured = ref<boolean | null>(null)
const saving = ref(false)
const message = ref('')
const error = ref('')

function apiMessage(e: unknown): string {
  const detail = (e as { response?: { data?: { error?: string } } })?.response?.data?.error
  return detail ?? t('challenge.saveFailed')
}

async function load() {
  form.value = null
  message.value = ''
  error.value = ''
  if (!hostCode.value) return
  try {
    const r = await challengeApi.get(hostCode.value)
    form.value = { ...r.data.data.challenge }
    prefixes.value = (r.data.data.challenge.api_path_prefixes ?? []).join('\n')
    secretConfigured.value = r.data.data.secret_configured
  } catch (e) {
    error.value = apiMessage(e)
  }
}

async function save() {
  if (!form.value) return
  saving.value = true
  message.value = ''
  error.value = ''
  try {
    const body = {
      ...form.value,
      api_path_prefixes: prefixes.value.split('\n').map((p) => p.trim()).filter((p) => p.length > 0),
    }
    await challengeApi.put(hostCode.value, body)
    message.value = t('challenge.saved')
  } catch (e) {
    error.value = apiMessage(e)
  } finally {
    saving.value = false
  }
}

onMounted(async () => {
  try {
    const r = await hostsApi.list()
    hosts.value = r.data.data ?? []
  } catch (e) {
    error.value = apiMessage(e)
  }
})
</script>

<template>
  <div class="min-h-screen flex items-center justify-center bg-gray-900">
    <div class="bg-white rounded-xl shadow-xl p-8 w-full max-w-sm">
      <div class="text-center mb-6">
        <h1 class="text-2xl font-bold text-gray-900">{{ $t('auth.loginTitle') }}</h1>
        <p class="text-sm text-gray-500 mt-1">{{ $t('auth.loginSubtitle') }}</p>
      </div>

      <form v-if="step === 'password'" @submit.prevent="handleLogin" class="space-y-4">
        <div>
          <label for="login-username" class="block text-sm font-medium text-gray-700 mb-1">{{ $t('auth.username') }}</label>
          <input
            id="login-username"
            v-model="form.username"
            type="text"
            autocomplete="username"
            placeholder="admin"
            required
            class="w-full border border-gray-300 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
        </div>
        <div>
          <label for="login-password" class="block text-sm font-medium text-gray-700 mb-1">{{ $t('auth.password') }}</label>
          <input
            id="login-password"
            v-model="form.password"
            type="password"
            autocomplete="current-password"
            placeholder="••••••••"
            required
            class="w-full border border-gray-300 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
        </div>
        <div v-if="error" role="alert" class="text-red-600 text-sm bg-red-50 rounded p-2">{{ error }}</div>
        <button
          type="submit"
          :disabled="loading"
          class="w-full bg-blue-600 text-white rounded-lg py-2 text-sm font-medium hover:bg-blue-700 disabled:opacity-50 transition-colors"
        >
          {{ loading ? $t('auth.signingIn') : $t('auth.loginButton') }}
        </button>
      </form>

      <div v-if="step === 'password' && sso.enabled" class="mt-4">
        <div class="flex items-center gap-2 my-3 text-xs text-gray-400">
          <span class="flex-1 border-t border-gray-200"></span>{{ $t('auth.or') }}<span class="flex-1 border-t border-gray-200"></span>
        </div>
        <button
          type="button"
          @click="handleSso"
          :disabled="ssoLoading"
          class="w-full border border-gray-300 text-gray-800 rounded-lg py-2 text-sm font-medium hover:bg-gray-50 disabled:opacity-50 transition-colors"
        >
          {{ ssoLoading ? $t('auth.ssoRedirecting') : ssoLabel }}
        </button>
      </div>

      <form v-if="step === 'totp'" @submit.prevent="handleLogin" class="space-y-4">
        <p class="text-sm text-gray-600">{{ $t('auth.totpPrompt') }}</p>
        <div>
          <label for="login-totp" class="block text-sm font-medium text-gray-700 mb-1">{{ $t('auth.totpCode') }}</label>
          <input
            id="login-totp"
            ref="codeInput"
            v-model="form.code"
            type="text"
            inputmode="numeric"
            autocomplete="one-time-code"
            pattern="[0-9]{6}"
            maxlength="6"
            placeholder="123456"
            required
            class="w-full border border-gray-300 rounded-lg px-3 py-2 text-sm tracking-widest focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
        </div>
        <div v-if="error" role="alert" class="text-red-600 text-sm bg-red-50 rounded p-2">{{ error }}</div>
        <button
          type="submit"
          :disabled="loading"
          class="w-full bg-blue-600 text-white rounded-lg py-2 text-sm font-medium hover:bg-blue-700 disabled:opacity-50 transition-colors"
        >
          {{ loading ? $t('auth.signingIn') : $t('auth.verifyButton') }}
        </button>
        <button
          type="button"
          @click="backToPassword"
          class="w-full text-sm text-gray-500 hover:text-gray-700"
        >
          {{ $t('auth.backToPassword') }}
        </button>
      </form>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useAuthStore } from '../stores/auth'
import { oidcApi } from '../api'
import { OIDC_ERROR_KEY } from '../oidcCallback'

const router = useRouter()
const auth = useAuthStore()
const { t } = useI18n()
const form = ref({ username: '', password: '', code: '' })
const step = ref<'password' | 'totp'>('password')
const loading = ref(false)
const error = ref('')
const codeInput = ref<HTMLInputElement | null>(null)
const sso = ref({ enabled: false, displayName: '' })
const ssoLoading = ref(false)

// The name the server reports when `[oidc] display_name` is not set
// (`default_display_name` in crates/waf-common/src/access_config.rs). It is
// English, so it is replaced by the translated generic label; a name the
// operator chose (a provider or company name) is shown as given.
const SERVER_DEFAULT_SSO_NAME = 'Single sign-on'
const ssoLabel = computed(() => {
  const name = sso.value.displayName.trim()
  return name === '' || name === SERVER_DEFAULT_SSO_NAME
    ? t('auth.ssoButtonDefault')
    : t('auth.ssoButton', { name })
})

onMounted(async () => {
  const failed = sessionStorage.getItem(OIDC_ERROR_KEY)
  if (failed) {
    sessionStorage.removeItem(OIDC_ERROR_KEY)
    error.value = t('auth.ssoFailed', { reason: failed })
  }
  try {
    const resp = await oidcApi.info()
    const data = resp.data.data
    sso.value = { enabled: !!data?.enabled, displayName: data?.display_name || '' }
  } catch (_) {
    sso.value = { enabled: false, displayName: '' }
  }
})

/** Off to the identity provider; it sends the browser back to /ui/oidc/callback. */
async function handleSso() {
  ssoLoading.value = true
  error.value = ''
  try {
    const resp = await oidcApi.start()
    window.location.assign(resp.data.data.authorization_url)
  } catch (e: any) {
    error.value = e.response?.data?.error || e.message || t('auth.loginFailed')
    ssoLoading.value = false
  }
}

/** The server's answer, mapped to a message in the UI's language. */
function messageFor(e: any): string {
  const status = e.response?.status
  const body = e.response?.data
  if (status === 429) return t('auth.tooManyAttempts')
  if (body?.totp_required) {
    return step.value === 'totp' && form.value.code ? t('auth.totpInvalid') : ''
  }
  if (status === 401) return t('auth.invalidCredentials')
  return body?.error || e.message || t('auth.loginFailed')
}

async function handleLogin() {
  loading.value = true
  error.value = ''
  try {
    const code = step.value === 'totp' ? form.value.code.trim() : undefined
    await auth.login(form.value.username, form.value.password, code)
    router.push('/dashboard')
  } catch (e: any) {
    const needsCode = !!e.response?.data?.totp_required
    error.value = messageFor(e)
    if (needsCode && step.value === 'password') {
      step.value = 'totp'
      form.value.code = ''
      await nextTick()
      codeInput.value?.focus()
    } else if (needsCode) {
      form.value.code = ''
    }
  } finally {
    loading.value = false
  }
}

function backToPassword() {
  step.value = 'password'
  form.value.password = ''
  form.value.code = ''
  error.value = ''
}
</script>

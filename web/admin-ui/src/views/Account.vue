<template>
  <Layout>
    <div class="p-6 max-w-2xl">
      <h2 class="text-xl font-semibold text-gray-800 mb-6">{{ $t('account.title') }}</h2>

      <div v-if="notice" role="status" class="mb-4 text-sm text-green-700 bg-green-50 rounded p-3">{{ notice }}</div>
      <div v-if="error" role="alert" class="mb-4 text-sm text-red-600 bg-red-50 rounded p-3">{{ error }}</div>

      <!-- Password change (local accounts only) -->
      <div v-if="auth.authSource === 'local'" class="bg-white rounded-xl shadow-sm p-4 mb-6">
        <h3 class="text-sm font-semibold text-gray-700 mb-1">{{ $t('account.passwordTitle') }}</h3>
        <p class="text-sm text-gray-500 mb-4">{{ $t('account.passwordIntro') }}</p>
        <form @submit.prevent="changePassword" class="space-y-3 max-w-md">
          <div>
            <label for="cur-pass" class="block text-xs text-gray-600 mb-1">{{ $t('account.currentPassword') }}</label>
            <input
              id="cur-pass"
              v-model="currentPassword"
              type="password"
              autocomplete="current-password"
              required
              class="w-full border border-gray-300 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>
          <div>
            <label for="new-pass" class="block text-xs text-gray-600 mb-1">{{ $t('account.newPassword') }}</label>
            <input
              id="new-pass"
              v-model="newPassword"
              type="password"
              autocomplete="new-password"
              minlength="12"
              required
              class="w-full border border-gray-300 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>
          <div>
            <label for="confirm-pass" class="block text-xs text-gray-600 mb-1">{{ $t('account.confirmPassword') }}</label>
            <input
              id="confirm-pass"
              v-model="confirmPassword"
              type="password"
              autocomplete="new-password"
              minlength="12"
              required
              class="w-full border border-gray-300 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>
          <button type="submit" :disabled="busy" class="btn-primary text-sm">{{ $t('account.updatePassword') }}</button>
        </form>
      </div>

      <!-- Two-factor authentication of the signed-in account -->
      <div class="bg-white rounded-xl shadow-sm p-4 mb-6">
        <h3 class="text-sm font-semibold text-gray-700 mb-1">{{ $t('account.totpTitle') }}</h3>
        <p class="text-sm text-gray-500 mb-4">{{ $t('account.totpIntro') }}</p>

        <p v-if="status === null" class="text-sm text-gray-500">{{ $t('common.loading') }}</p>

        <!-- Not enabled, no enrolment in progress -->
        <div v-else-if="!status.enabled && !enrolment">
          <p class="text-sm mb-3">
            {{ $t('account.status') }}:
            <span class="font-medium text-gray-700">{{ $t('account.totpOff') }}</span>
          </p>
          <button @click="startEnrolment" :disabled="busy" class="btn-primary text-sm">
            {{ $t('account.enable') }}
          </button>
        </div>

        <!-- Enrolment: show the secret once, confirm with a code -->
        <div v-else-if="!status.enabled && enrolment" class="space-y-4">
          <p class="text-sm text-gray-600">{{ $t('account.enrolStep1') }}</p>
          <div>
            <p class="text-xs text-gray-500 mb-1">{{ $t('account.secret') }}</p>
            <code class="block bg-gray-100 rounded px-3 py-2 text-sm tracking-wider break-all select-all">{{ groupedSecret }}</code>
          </div>
          <div>
            <p class="text-xs text-gray-500 mb-1">{{ $t('account.otpauthUri') }}</p>
            <code class="block bg-gray-100 rounded px-3 py-2 text-xs break-all select-all">{{ enrolment.otpauth_uri }}</code>
            <button @click="copyUri" type="button" class="mt-2 text-xs text-blue-600 hover:text-blue-800">
              {{ copied ? $t('account.copied') : $t('account.copyUri') }}
            </button>
          </div>
          <p class="text-xs text-amber-700 bg-amber-50 rounded p-2">{{ $t('account.secretShownOnce') }}</p>
          <form @submit.prevent="confirmEnrolment" class="space-y-2">
            <label for="totp-confirm" class="block text-sm font-medium text-gray-700">{{ $t('account.enrolStep2') }}</label>
            <div class="flex gap-2">
              <input
                id="totp-confirm"
                v-model="confirmCode"
                type="text"
                inputmode="numeric"
                autocomplete="one-time-code"
                pattern="[0-9]{6}"
                maxlength="6"
                placeholder="123456"
                required
                class="w-40 border border-gray-300 rounded-lg px-3 py-2 text-sm tracking-widest focus:outline-none focus:ring-2 focus:ring-blue-500"
              />
              <button type="submit" :disabled="busy" class="btn-primary text-sm">{{ $t('account.confirm') }}</button>
              <button type="button" @click="cancelEnrolment" :disabled="busy" class="btn-secondary text-sm">
                {{ $t('common.cancel') }}
              </button>
            </div>
          </form>
        </div>

        <!-- Enabled: disable with a current code or the password -->
        <div v-else class="space-y-3">
          <p class="text-sm">
            {{ $t('account.status') }}:
            <span class="font-medium text-green-700">{{ $t('account.totpOn') }}</span>
          </p>
          <form @submit.prevent="disableTotp" class="space-y-2">
            <p class="text-sm text-gray-600">{{ $t('account.disableHint') }}</p>
            <div class="flex gap-4 text-sm">
              <label class="flex items-center gap-1">
                <input type="radio" value="code" v-model="disableWith" /> {{ $t('account.withCode') }}
              </label>
              <label class="flex items-center gap-1">
                <input type="radio" value="password" v-model="disableWith" /> {{ $t('account.withPassword') }}
              </label>
            </div>
            <div class="flex gap-2">
              <input
                v-if="disableWith === 'code'"
                v-model="disableSecret"
                :aria-label="$t('auth.totpCode')"
                type="text"
                inputmode="numeric"
                autocomplete="one-time-code"
                pattern="[0-9]{6}"
                maxlength="6"
                placeholder="123456"
                required
                class="w-40 border border-gray-300 rounded-lg px-3 py-2 text-sm tracking-widest focus:outline-none focus:ring-2 focus:ring-blue-500"
              />
              <input
                v-else
                v-model="disableSecret"
                :aria-label="$t('auth.password')"
                type="password"
                autocomplete="current-password"
                required
                class="w-64 border border-gray-300 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
              />
              <button type="submit" :disabled="busy" class="btn-danger text-sm">{{ $t('account.disable') }}</button>
            </div>
          </form>
        </div>

        <p class="text-xs text-gray-400 mt-4">{{ $t('account.sessionsNote') }}</p>
      </div>

      <!-- Recovery: an administrator clears another account's second factor -->
      <div v-if="auth.role === 'admin'" class="bg-white rounded-xl shadow-sm p-4">
        <h3 class="text-sm font-semibold text-gray-700 mb-1">{{ $t('account.resetTitle') }}</h3>
        <p class="text-sm text-gray-500 mb-3">{{ $t('account.resetIntro') }}</p>
        <form @submit.prevent="resetOther" class="flex gap-2">
          <input
            v-model="resetUsername"
            :aria-label="$t('auth.username')"
            type="text"
            :placeholder="$t('auth.username')"
            required
            class="w-64 border border-gray-300 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
          <button type="submit" :disabled="busy" class="btn-danger text-sm">{{ $t('account.resetButton') }}</button>
        </form>
      </div>
    </div>
  </Layout>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Layout from '../components/Layout.vue'
import { accountApi } from '../api'
import { useAuthStore } from '../stores/auth'

interface TotpStatus {
  enabled: boolean
}

interface Enrolment {
  secret: string
  otpauth_uri: string
}

const { t } = useI18n()
const auth = useAuthStore()

const status = ref<TotpStatus | null>(null)
const enrolment = ref<Enrolment | null>(null)
const confirmCode = ref('')
const disableWith = ref<'code' | 'password'>('code')
const disableSecret = ref('')
const resetUsername = ref('')
const currentPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const busy = ref(false)
const copied = ref(false)
const error = ref('')
const notice = ref('')

const groupedSecret = computed(() => (enrolment.value?.secret || '').replace(/(.{4})/g, '$1 ').trim())

/** The server's refusal, in the UI's language where the case is known. */
function messageFor(e: any): string {
  const statusCode = e.response?.status
  if (statusCode === 429) return t('auth.tooManyAttempts')
  if (statusCode === 409) return t('account.alreadyEnabled')
  return e.response?.data?.error || e.message || t('account.requestFailed')
}

function reset() {
  error.value = ''
  notice.value = ''
}

/** Enabling and disabling revoke every refresh token of the account; the
 * answer carries a fresh pair for this session. */
function adoptTokens(data: any) {
  if (data?.access_token && data?.refresh_token) {
    auth.setTokens(data.access_token, data.refresh_token)
  }
}

async function load() {
  try {
    const resp = await accountApi.totpStatus()
    status.value = resp.data.data
  } catch (e: any) {
    error.value = messageFor(e)
  }
}

async function startEnrolment() {
  reset()
  busy.value = true
  try {
    const resp = await accountApi.totpSetup()
    enrolment.value = resp.data.data
    confirmCode.value = ''
  } catch (e: any) {
    error.value = messageFor(e)
  } finally {
    busy.value = false
  }
}

async function confirmEnrolment() {
  reset()
  busy.value = true
  try {
    const resp = await accountApi.totpVerify(confirmCode.value.trim())
    adoptTokens(resp.data.data)
    enrolment.value = null
    status.value = { enabled: true }
    notice.value = t('account.enabledNotice')
  } catch (e: any) {
    error.value = e.response?.status === 400 ? t('auth.totpInvalid') : messageFor(e)
    confirmCode.value = ''
  } finally {
    busy.value = false
  }
}

async function changePassword() {
  reset()
  if (newPassword.value !== confirmPassword.value) {
    error.value = t('account.passwordMismatch')
    return
  }
  busy.value = true
  try {
    const resp = await accountApi.changePassword(currentPassword.value, newPassword.value)
    adoptTokens(resp.data.data)
    currentPassword.value = ''
    newPassword.value = ''
    confirmPassword.value = ''
    notice.value = t('account.passwordUpdated')
  } catch (e: any) {
    error.value = messageFor(e)
  } finally {
    busy.value = false
  }
}

async function cancelEnrolment() {
  reset()
  busy.value = true
  try {
    await accountApi.totpCancel()
  } catch (_) {}
  enrolment.value = null
  confirmCode.value = ''
  busy.value = false
}

async function copyUri() {
  if (!enrolment.value) return
  try {
    await navigator.clipboard.writeText(enrolment.value.otpauth_uri)
    copied.value = true
    setTimeout(() => (copied.value = false), 2000)
  } catch {
    copied.value = false
  }
}

async function disableTotp() {
  reset()
  if (!confirm(t('account.disableConfirm'))) return
  busy.value = true
  try {
    const body = disableWith.value === 'code' ? { code: disableSecret.value.trim() } : { password: disableSecret.value }
    const resp = await accountApi.totpDisable(body)
    adoptTokens(resp.data.data)
    status.value = { enabled: false }
    notice.value = t('account.disabledNotice')
  } catch (e: any) {
    error.value =
      e.response?.status === 400
        ? disableWith.value === 'code'
          ? t('auth.totpInvalid')
          : t('auth.invalidCredentials')
        : messageFor(e)
  } finally {
    disableSecret.value = ''
    busy.value = false
  }
}

async function resetOther() {
  reset()
  const username = resetUsername.value.trim()
  if (!username || !confirm(t('account.resetConfirm', { username }))) return
  busy.value = true
  try {
    await accountApi.totpReset(username)
    notice.value = t('account.resetNotice', { username })
    resetUsername.value = ''
  } catch (e: any) {
    error.value = e.response?.status === 404 ? t('account.userNotFound') : messageFor(e)
  } finally {
    busy.value = false
  }
}

onMounted(load)
</script>

<!--
  Two-person approval (C01). A high-risk change named in [approvals] is held
  when requested; a different account with the same right on the same site
  approves it, and the server then runs it as the requester. Every step is in
  the audit log. Requests expire unless decided in time.
-->
<template>
  <Layout>
    <div class="p-6">
      <h2 class="text-xl font-semibold text-gray-800 mb-1">{{ $t('access.approvalsTitle') }}</h2>
      <p class="text-sm text-gray-500 mb-6">{{ $t('access.approvalsSubtitle') }}</p>

      <div class="flex gap-3 mb-4 items-center">
        <select v-model="status" @change="load" :aria-label="$t('access.status')" class="input text-sm w-48">
          <option value="pending">{{ $t('access.statuses.pending') }}</option>
          <option value="">{{ $t('access.allStatuses') }}</option>
        </select>
        <button @click="load" class="btn-secondary text-sm">{{ $t('common.refresh') }}</button>
      </div>

      <div v-if="error" role="alert" class="mb-4 text-sm text-red-700 bg-red-50 border border-red-200 rounded px-3 py-2">
        {{ error }}
      </div>

      <div class="bg-white rounded-xl shadow-sm overflow-hidden">
        <div class="overflow-x-auto">
          <table class="w-full text-sm">
            <thead class="bg-gray-50 border-b">
              <tr>
                <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('auditLog.time') }}</th>
                <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('access.action') }}</th>
                <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('access.site') }}</th>
                <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('access.requestedBy') }}</th>
                <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('access.status') }}</th>
                <th class="text-end px-4 py-3 font-medium text-gray-600">{{ $t('common.actions') }}</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-100">
              <tr v-for="a in approvals" :key="a.id" class="hover:bg-gray-50 align-top">
                <td class="px-4 py-3 text-xs text-gray-400 whitespace-nowrap">
                  {{ fmtTime(a.created_at) }}
                  <div v-if="a.status === 'pending'">{{ $t('access.expires', { time: fmtTime(a.expires_at) }) }}</div>
                </td>
                <td class="px-4 py-3">
                  <div class="font-mono text-xs text-gray-800">{{ a.action }}</div>
                  <div class="font-mono text-xs text-gray-500">{{ a.method }} {{ a.path }}</div>
                  <pre v-if="a.body" class="mt-1 text-xs bg-gray-50 rounded p-1 max-w-md overflow-x-auto">{{ a.body }}</pre>
                </td>
                <td class="px-4 py-3 font-mono text-xs text-gray-600">{{ a.host_code ?? '—' }}</td>
                <td class="px-4 py-3 text-gray-800">{{ a.requested_by_name }}</td>
                <td class="px-4 py-3 text-xs">
                  <span class="font-medium">{{ $t(`access.statuses.${a.status}`) }}</span>
                  <div v-if="a.decided_by_name" class="text-gray-500">{{ a.decided_by_name }}</div>
                  <div v-if="a.decision_note" class="text-gray-500 italic">{{ a.decision_note }}</div>
                  <div v-if="a.result_status" class="text-gray-400">HTTP {{ a.result_status }}</div>
                </td>
                <td class="px-4 py-3 text-end whitespace-nowrap">
                  <template v-if="a.may_decide">
                    <button @click="decide(a, 'approve')" class="text-xs text-green-700 hover:text-green-900 me-3">{{ $t('access.approve') }}</button>
                    <button @click="decide(a, 'reject')" class="text-xs text-red-600 hover:text-red-800">{{ $t('access.reject') }}</button>
                  </template>
                  <button
                    v-else-if="a.status === 'pending' && a.requested_by_name === auth.username"
                    @click="cancel(a)"
                    class="text-xs text-gray-600 hover:text-gray-800"
                  >{{ $t('common.cancel') }}</button>
                </td>
              </tr>
              <tr v-if="!approvals.length">
                <td colspan="6" class="px-4 py-6 text-center text-gray-400">{{ $t('common.noData') }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  </Layout>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { accessApi, type Approval } from '../api'
import { useAuthStore } from '../stores/auth'
import Layout from '../components/Layout.vue'

const { t } = useI18n()
const auth = useAuthStore()
const approvals = ref<Approval[]>([])
const status = ref('pending')
const error = ref('')

function fmtTime(s: string): string {
  return new Date(s).toLocaleString()
}

function fail(e: any) {
  error.value = e?.response?.data?.error || e?.message || t('access.failed')
}

async function load() {
  error.value = ''
  try {
    const r = await accessApi.listApprovals(status.value)
    approvals.value = r.data.data ?? []
  } catch (e) {
    approvals.value = []
    fail(e)
  }
}

async function decide(a: Approval, how: 'approve' | 'reject') {
  const question = how === 'approve' ? 'access.confirmApprove' : 'access.confirmReject'
  const note = prompt(t(question, { action: a.action }))
  if (note === null) return
  error.value = ''
  try {
    const r = how === 'approve' ? await accessApi.approve(a.id, note) : await accessApi.reject(a.id, note)
    const result = r.data.result_status
    if (typeof result === 'number' && result >= 400) {
      error.value = t('access.executedWithError', { status: result })
    }
  } catch (e) {
    fail(e)
  }
  await load()
}

async function cancel(a: Approval) {
  error.value = ''
  try {
    await accessApi.cancel(a.id)
  } catch (e) {
    fail(e)
  }
  await load()
}

onMounted(load)
</script>

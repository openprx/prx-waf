<!--
  Accounts and their global role (C01). A global role applies to every site;
  `member` holds none, so the account only has the rights of its teams (see
  Teams). Role changes and deletions can need a second person's approval;
  the server then answers 202 and the change waits under Approvals.
-->
<template>
  <Layout>
    <div class="p-6">
      <h2 class="text-xl font-semibold text-gray-800 mb-1">{{ $t('access.usersTitle') }}</h2>
      <p class="text-sm text-gray-500 mb-6">{{ $t('access.usersSubtitle') }}</p>

      <form @submit.prevent="create" class="flex gap-3 mb-4 flex-wrap items-center">
        <input v-model.trim="newUser.username" :placeholder="$t('auth.username')" required class="input text-sm w-48" />
        <input v-model.trim="newUser.email" type="email" :placeholder="$t('access.email')" class="input text-sm w-56" />
        <button type="submit" class="btn-primary text-sm">{{ $t('access.createUser') }}</button>
      </form>

      <div v-if="oneTime" role="status" class="mb-4 text-sm bg-amber-50 border border-amber-200 rounded px-3 py-2">
        {{ $t('access.oneTimePassword', { user: oneTime.user }) }}
        <code class="font-mono ms-1 select-all">{{ oneTime.password }}</code>
        <button @click="oneTime = null" class="ms-3 text-xs text-gray-500 hover:text-gray-700">{{ $t('common.close') }}</button>
      </div>
      <div v-if="error" role="alert" class="mb-4 text-sm text-red-700 bg-red-50 border border-red-200 rounded px-3 py-2">
        {{ error }}
      </div>

      <div class="bg-white rounded-xl shadow-sm overflow-hidden">
        <div class="overflow-x-auto">
          <table class="w-full text-sm">
            <thead class="bg-gray-50 border-b">
              <tr>
                <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('auth.username') }}</th>
                <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('access.source') }}</th>
                <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('access.globalRole') }}</th>
                <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('access.active') }}</th>
                <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('access.lastLogin') }}</th>
                <th class="text-end px-4 py-3 font-medium text-gray-600">{{ $t('common.actions') }}</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-100">
              <tr v-for="u in users" :key="u.id" class="hover:bg-gray-50">
                <td class="px-4 py-3 text-gray-800">
                  {{ u.username }}
                  <span v-if="u.email" class="text-xs text-gray-400 ms-1">{{ u.email }}</span>
                </td>
                <td class="px-4 py-3 text-xs text-gray-600">{{ u.auth_source === 'oidc' ? $t('access.sourceOidc') : $t('access.sourceLocal') }}</td>
                <td class="px-4 py-3">
                  <select
                    :value="u.role"
                    @change="setRole(u, ($event.target as HTMLSelectElement).value)"
                    :aria-label="$t('access.globalRole')"
                    class="input text-xs py-1"
                  >
                    <option v-for="r in GLOBAL_ROLES" :key="r" :value="r">{{ $t(`access.roles.${r}`) }}</option>
                  </select>
                </td>
                <td class="px-4 py-3">
                  <input
                    type="checkbox"
                    :checked="u.is_active"
                    @change="setActive(u, ($event.target as HTMLInputElement).checked)"
                    :aria-label="$t('access.active')"
                  />
                </td>
                <td class="px-4 py-3 text-xs text-gray-400 whitespace-nowrap">{{ u.last_login ? fmtTime(u.last_login) : '—' }}</td>
                <td class="px-4 py-3 text-end whitespace-nowrap">
                  <button
                    v-if="u.auth_source === 'local'"
                    @click="resetPassword(u)"
                    class="text-xs text-blue-600 hover:text-blue-800 me-3"
                  >{{ $t('access.resetPassword') }}</button>
                  <button @click="remove(u)" class="text-xs text-red-600 hover:text-red-800">{{ $t('common.delete') }}</button>
                </td>
              </tr>
              <tr v-if="!users.length">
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
import { accessApi, GLOBAL_ROLES, type AdminUser } from '../api'
import Layout from '../components/Layout.vue'

const { t } = useI18n()
const users = ref<AdminUser[]>([])
const error = ref('')
const newUser = ref({ username: '', email: '' })
const oneTime = ref<{ user: string; password: string } | null>(null)

function fail(e: any) {
  error.value = e?.response?.data?.error || e?.message || t('access.failed')
}

function fmtTime(s: string): string {
  return new Date(s).toLocaleString()
}

async function load() {
  error.value = ''
  try {
    const r = await accessApi.listUsers()
    users.value = r.data.data ?? []
  } catch (e) {
    users.value = []
    fail(e)
  }
}

async function create() {
  error.value = ''
  try {
    const r = await accessApi.createUser(newUser.value.username, newUser.value.email || undefined)
    oneTime.value = { user: r.data.data.user.username, password: r.data.data.initial_password }
    newUser.value = { username: '', email: '' }
    await load()
  } catch (e) {
    fail(e)
  }
}

async function update(u: AdminUser, body: { role?: string; is_active?: boolean }) {
  error.value = ''
  try {
    await accessApi.updateUser(u.id, body)
  } catch (e) {
    fail(e)
  }
  await load()
}

function setRole(u: AdminUser, role: string) {
  void update(u, { role })
}

function setActive(u: AdminUser, isActive: boolean) {
  void update(u, { is_active: isActive })
}

async function resetPassword(u: AdminUser) {
  if (!confirm(t('access.confirmReset', { user: u.username }))) return
  error.value = ''
  try {
    const r = await accessApi.resetPassword(u.id)
    if (r.status === 200) oneTime.value = { user: u.username, password: r.data.data.password }
  } catch (e) {
    fail(e)
  }
}

async function remove(u: AdminUser) {
  if (!confirm(t('access.confirmDeleteUser', { user: u.username }))) return
  error.value = ''
  try {
    await accessApi.deleteUser(u.id)
  } catch (e) {
    fail(e)
  }
  await load()
}

onMounted(load)
</script>

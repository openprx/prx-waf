<!--
  Teams (C01): a team holds sites (host codes) and members; a member's team
  role (viewer, operator, site admin) applies to the team's sites only.
  Members a provider maps through OIDC are marked and replaced at their next
  sign-in. Membership and site changes can need a second person's approval.
-->
<template>
  <Layout>
    <div class="p-6">
      <h2 class="text-xl font-semibold text-gray-800 mb-1">{{ $t('access.teamsTitle') }}</h2>
      <p class="text-sm text-gray-500 mb-6">{{ $t('access.teamsSubtitle') }}</p>

      <form @submit.prevent="createTeam" class="flex gap-3 mb-4 flex-wrap items-center">
        <input v-model.trim="newTeam.name" :placeholder="$t('access.teamName')" required class="input text-sm w-48" />
        <input v-model.trim="newTeam.description" :placeholder="$t('access.description')" class="input text-sm w-72" />
        <button type="submit" class="btn-primary text-sm">{{ $t('access.createTeam') }}</button>
      </form>

      <div v-if="error" role="alert" class="mb-4 text-sm text-red-700 bg-red-50 border border-red-200 rounded px-3 py-2">
        {{ error }}
      </div>

      <div v-if="!teams.length" class="text-sm text-gray-400">{{ $t('common.noData') }}</div>

      <div v-for="team in teams" :key="team.id" class="bg-white rounded-xl shadow-sm p-4 mb-4">
        <div class="flex items-center justify-between mb-3">
          <div>
            <h3 class="font-semibold text-gray-800">{{ team.name }}</h3>
            <p v-if="team.description" class="text-xs text-gray-500">{{ team.description }}</p>
          </div>
          <button @click="deleteTeam(team)" class="text-xs text-red-600 hover:text-red-800">{{ $t('common.delete') }}</button>
        </div>

        <div class="grid md:grid-cols-2 gap-6">
          <section>
            <h4 class="text-sm font-medium text-gray-700 mb-2">{{ $t('access.members') }}</h4>
            <ul class="divide-y divide-gray-100 text-sm mb-2">
              <li v-for="m in team.members" :key="m.user_id" class="py-1.5 flex items-center gap-2">
                <span class="flex-1 text-gray-800">
                  {{ m.username }}
                  <span v-if="m.source === 'oidc'" class="text-xs text-gray-400 ml-1">{{ $t('access.sourceOidc') }}</span>
                </span>
                <select
                  :value="m.role"
                  @change="putMember(team, m.user_id, ($event.target as HTMLSelectElement).value)"
                  :aria-label="$t('access.teamRole')"
                  class="input text-xs py-1"
                >
                  <option v-for="r in TEAM_ROLES" :key="r" :value="r">{{ $t(`access.roles.${r}`) }}</option>
                </select>
                <button @click="removeMember(team, m.user_id)" class="text-xs text-red-600 hover:text-red-800">
                  {{ $t('common.remove') }}
                </button>
              </li>
              <li v-if="!team.members.length" class="py-1.5 text-gray-400">{{ $t('common.noData') }}</li>
            </ul>
            <form @submit.prevent="addMember(team)" class="flex gap-2 items-center">
              <select v-model="pick(team.id).user" required :aria-label="$t('auth.username')" class="input text-xs py-1 flex-1">
                <option value="" disabled>{{ $t('auth.username') }}</option>
                <option v-for="u in users" :key="u.id" :value="u.id">{{ u.username }}</option>
              </select>
              <select v-model="pick(team.id).role" :aria-label="$t('access.teamRole')" class="input text-xs py-1">
                <option v-for="r in TEAM_ROLES" :key="r" :value="r">{{ $t(`access.roles.${r}`) }}</option>
              </select>
              <button type="submit" class="btn-secondary text-xs">{{ $t('access.addMember') }}</button>
            </form>
          </section>

          <section>
            <h4 class="text-sm font-medium text-gray-700 mb-2">{{ $t('access.sites') }}</h4>
            <ul class="flex flex-wrap gap-2 mb-2">
              <li v-for="s in team.sites" :key="s" class="bg-gray-100 rounded px-2 py-0.5 text-xs font-mono flex items-center gap-1">
                {{ s }}
                <button @click="removeSite(team, s)" :aria-label="$t('common.remove')" class="text-gray-400 hover:text-red-600">×</button>
              </li>
              <li v-if="!team.sites.length" class="text-sm text-gray-400">{{ $t('common.noData') }}</li>
            </ul>
            <form @submit.prevent="addSite(team)" class="flex gap-2 items-center">
              <select v-model="pick(team.id).site" required :aria-label="$t('access.site')" class="input text-xs py-1 flex-1">
                <option value="" disabled>{{ $t('access.site') }}</option>
                <option v-for="h in hosts" :key="h.code" :value="h.code">{{ h.host }}:{{ h.port }} ({{ h.code }})</option>
              </select>
              <button type="submit" class="btn-secondary text-xs">{{ $t('access.addSite') }}</button>
            </form>
          </section>
        </div>
      </div>
    </div>
  </Layout>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { accessApi, hostsApi, TEAM_ROLES, type AdminUser, type Team } from '../api'
import Layout from '../components/Layout.vue'

const { t } = useI18n()
const teams = ref<Team[]>([])
const users = ref<AdminUser[]>([])
const hosts = ref<{ code: string; host: string; port: number }[]>([])
const error = ref('')
const newTeam = ref({ name: '', description: '' })
const picks = reactive<Record<string, { user: string; role: string; site: string }>>({})

function pick(teamId: string) {
  if (!picks[teamId]) picks[teamId] = { user: '', role: 'viewer', site: '' }
  return picks[teamId]
}

function fail(e: any) {
  error.value = e?.response?.data?.error || e?.message || t('access.failed')
}

async function load() {
  try {
    const [tr, ur, hr] = await Promise.all([accessApi.listTeams(), accessApi.listUsers(), hostsApi.list()])
    teams.value = tr.data.data ?? []
    users.value = ur.data.data ?? []
    hosts.value = hr.data.data ?? []
  } catch (e) {
    fail(e)
  }
}

async function run(action: () => Promise<unknown>) {
  error.value = ''
  try {
    await action()
  } catch (e) {
    fail(e)
  }
  await load()
}

function createTeam() {
  void run(async () => {
    await accessApi.createTeam(newTeam.value.name, newTeam.value.description || undefined)
    newTeam.value = { name: '', description: '' }
  })
}

function deleteTeam(team: Team) {
  if (!confirm(t('access.confirmDeleteTeam', { team: team.name }))) return
  void run(() => accessApi.deleteTeam(team.id))
}

function putMember(team: Team, userId: string, role: string) {
  void run(() => accessApi.putMember(team.id, userId, role))
}

function addMember(team: Team) {
  const p = pick(team.id)
  void run(async () => {
    await accessApi.putMember(team.id, p.user, p.role)
    p.user = ''
  })
}

function removeMember(team: Team, userId: string) {
  void run(() => accessApi.deleteMember(team.id, userId))
}

function addSite(team: Team) {
  const p = pick(team.id)
  void run(async () => {
    await accessApi.putSite(team.id, p.site)
    p.site = ''
  })
}

function removeSite(team: Team, site: string) {
  void run(() => accessApi.deleteSite(team.id, site))
}

onMounted(load)
</script>

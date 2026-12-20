<template>
  <div class="flex h-screen bg-gray-100">
    <!-- Sidebar -->
    <aside class="w-64 bg-gray-900 text-white flex flex-col">
      <div class="px-6 py-4 border-b border-gray-700">
        <h1 class="text-lg font-bold text-white">PRX-WAF</h1>
        <p class="text-xs text-gray-400">{{ $t('auth.adminPanel') }}</p>
      </div>
      <nav class="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        <NavItem v-if="auth.can('system.read')" to="/dashboard" :icon="LayoutDashboard">{{ $t('nav.dashboard') }}</NavItem>
        <NavItem v-if="auth.can('site.read')" to="/hosts" :icon="Globe">{{ $t('nav.hosts') }}</NavItem>
        <NavItem v-if="auth.can('policy.read')" to="/ip-rules" :icon="Shield">{{ $t('nav.ipRules') }}</NavItem>
        <NavItem v-if="auth.can('policy.read')" to="/url-rules" :icon="LinkIcon">{{ $t('nav.urlRules') }}</NavItem>
        <NavItem v-if="auth.can('site.events')" to="/security-events" :icon="AlertTriangle">{{ $t('nav.securityEvents') }}</NavItem>
        <NavItem v-if="auth.can('site.events')" to="/observations" :icon="Eye">{{ $t('nav.observations') }}</NavItem>
        <NavItem v-if="auth.can('policy.read')" to="/semantic-tuning" :icon="SlidersHorizontal">{{ $t('nav.semanticTuning') }}</NavItem>
        <NavItem v-if="auth.can('site.read')" to="/api-security" :icon="FileJson">{{ $t('nav.apiSecurity') }}</NavItem>
        <NavItem v-if="auth.can('site.events')" to="/tuning" :icon="Lightbulb">{{ $t('nav.tuning') }}</NavItem>
        <NavItem v-if="auth.can('policy.read')" to="/custom-rules" :icon="FileEdit">{{ $t('nav.customRules') }}</NavItem>
        <NavItem v-if="auth.can('policy.read')" to="/certificates" :icon="Lock">{{ $t('nav.certificates') }}</NavItem>
        <NavItem v-if="auth.can('site.read')" to="/cc-protection" :icon="ShieldCheck">{{ $t('nav.ccProtection') }}</NavItem>
        <NavItem v-if="auth.can('site.read')" to="/challenge" :icon="ShieldAlert">{{ $t('nav.challenge') }}</NavItem>
        <NavItem v-if="auth.can('system.admin')" to="/notifications" :icon="Bell">{{ $t('nav.notifications') }}</NavItem>
        <NavItem v-if="auth.can('audit.read')" to="/audit-log" :icon="ScrollText">{{ $t('nav.auditLog') }}</NavItem>
        <NavItem v-if="auth.can('policy.read')" to="/config-drift" :icon="GitCompare">{{ $t('nav.configDrift') }}</NavItem>
        <NavItem v-if="auth.can('system.read')" to="/operations" :icon="Activity">{{ $t('nav.operations') }}</NavItem>
        <NavItem v-if="auth.can('system.read')" to="/settings" :icon="Settings">{{ $t('nav.settings') }}</NavItem>
        <NavItem to="/account" :icon="UserCog">{{ $t('nav.account') }}</NavItem>

        <div class="pt-2 pb-1 px-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">{{ $t('nav.access') }}</div>
        <NavItem v-if="auth.can('access.admin')" to="/users" :icon="Users">{{ $t('nav.users') }}</NavItem>
        <NavItem v-if="auth.can('access.read')" to="/teams" :icon="UsersRound">{{ $t('nav.teams') }}</NavItem>
        <NavItem v-if="auth.can('system.admin')" to="/tenants" :icon="Building2">{{ $t('nav.tenants') }}</NavItem>
        <NavItem to="/approvals" :icon="Stamp">{{ $t('nav.approvals') }}</NavItem>

        <template v-if="auth.can('system.read')">
          <div class="pt-2 pb-1 px-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">{{ $t('nav.extensions') }}</div>
          <NavItem to="/plugins" :icon="Cpu">{{ $t('nav.plugins') }}</NavItem>
          <NavItem to="/tunnels" :icon="Cable">{{ $t('nav.tunnels') }}</NavItem>

          <div class="pt-2 pb-1 px-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">{{ $t('nav.cluster') }}</div>
          <NavItem to="/cluster" :icon="Network">{{ $t('nav.clusterOverview') }}</NavItem>
          <NavItem v-if="auth.can('system.admin')" to="/cluster/tokens" :icon="Key">{{ $t('nav.clusterTokens') }}</NavItem>
          <NavItem to="/cluster/sync" :icon="RefreshCw">{{ $t('nav.clusterSync') }}</NavItem>
          <NavItem to="/cluster/quotas" :icon="Gauge">{{ $t('nav.clusterQuotas') }}</NavItem>

          <div class="pt-2 pb-1 px-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">{{ $t('nav.crowdsec') }}</div>
          <NavItem to="/crowdsec-settings" :icon="Cloud">{{ $t('nav.csSettings') }}</NavItem>
          <NavItem to="/crowdsec-decisions" :icon="Ban">{{ $t('nav.csDecisions') }}</NavItem>
          <NavItem to="/crowdsec-stats" :icon="BarChart3">{{ $t('nav.csStats') }}</NavItem>
        </template>

        <template v-if="auth.can('policy.read') || auth.can('system.read')">
          <div class="pt-2 pb-1 px-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">{{ $t('nav.rules') }}</div>
          <NavItem v-if="auth.can('policy.read')" to="/bot-management" :icon="BotIcon">{{ $t('nav.botDetection') }}</NavItem>
          <NavItem v-if="auth.can('policy.read')" to="/rules-management" :icon="ListChecks">{{ $t('nav.ruleManager') }}</NavItem>
          <NavItem v-if="auth.can('system.read')" to="/rule-packs" :icon="Package">{{ $t('nav.rulePacks') }}</NavItem>
        </template>
      </nav>
      <div class="px-4 py-3 border-t border-gray-700 space-y-2">
        <!-- Language switcher -->
        <div class="flex items-center gap-2">
          <Languages :size="14" class="text-gray-400 flex-shrink-0" />
          <select
            v-model="currentLocale"
            @change="changeLocale"
            class="flex-1 bg-gray-800 text-gray-300 text-xs rounded px-2 py-1 border border-gray-700 focus:outline-none focus:border-gray-500"
          >
            <option value="en">English</option>
            <option value="zh">中文</option>
            <option value="ja">日本語</option>
            <option value="ko">한국어</option>
            <option value="es">Español</option>
            <option value="fr">Français</option>
            <option value="de">Deutsch</option>
            <option value="ar">العربية</option>
            <option value="ru">Русский</option>
            <option value="ka">ქართული</option>
          </select>
        </div>
        <!-- User row -->
        <div class="flex items-center justify-between">
          <span class="text-sm text-gray-300 truncate">{{ auth.username }}</span>
          <button
            @click="handleLogout"
            class="text-xs text-gray-400 hover:text-white transition-colors"
          >{{ $t('common.logout') }}</button>
        </div>
      </div>
    </aside>

    <!-- Main content -->
    <main class="flex-1 overflow-y-auto">
      <div
        v-if="upgradeAvailable"
        role="status"
        class="m-4 mb-0 text-sm bg-blue-50 border border-blue-200 text-blue-900 rounded px-3 py-2 flex items-center gap-3"
      >
        <span class="flex-1">{{ $t('common.upgradeAvailable') }}</span>
        <button @click="reloadUi" class="text-xs font-medium underline">{{ $t('common.reloadNow') }}</button>
      </div>
      <div
        v-if="approvalNotice !== null"
        role="status"
        class="m-4 mb-0 text-sm bg-amber-50 border border-amber-200 text-amber-900 rounded px-3 py-2 flex items-center gap-3"
      >
        <span class="flex-1">{{ $t('access.heldForApproval') }}</span>
        <router-link to="/approvals" @click="approvalNotice = null" class="text-xs font-medium underline">{{ $t('nav.approvals') }}</router-link>
        <button @click="approvalNotice = null" class="text-xs text-amber-700 hover:text-amber-900">{{ $t('common.close') }}</button>
      </div>
      <slot />
    </main>
  </div>
</template>

<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { useAuthStore } from '../stores/auth'
import NavItem from './NavItem.vue'
import {
  LayoutDashboard,
  Globe,
  Shield,
  ShieldAlert,
  Link as LinkIcon,
  AlertTriangle,
  Eye,
  FileEdit,
  Lock,
  ShieldCheck,
  Bell,
  Settings,
  Cloud,
  Ban,
  BarChart3,
  ScrollText,
  Bot as BotIcon,
  ListChecks,
  Languages,
  Network,
  Key,
  RefreshCw,
  UserCog,
  SlidersHorizontal,
  FileJson,
  Lightbulb,
  Users,
  UsersRound,
  Stamp,
  GitCompare,
  Cpu,
  Cable,
  Building2,
  Package,
  Gauge,
  Activity,
} from 'lucide-vue-next'
import { approvalNotice, upgradeAvailable } from '../api'

const auth = useAuthStore()
const router = useRouter()
const { locale } = useI18n()

const currentLocale = ref(locale.value)

function changeLocale() {
  locale.value = currentLocale.value
  localStorage.setItem('locale', currentLocale.value)
}

function reloadUi() {
  window.location.reload()
}

async function handleLogout() {
  await auth.logout()
  router.push('/login')
}
</script>

import { createRouter, createWebHashHistory } from 'vue-router'
import type { RouteRecordRaw } from 'vue-router'
import { useAuthStore } from '../stores/auth'

const routes: RouteRecordRaw[] = [
  { path: '/', redirect: '/dashboard' },
  { path: '/login', component: () => import('../views/Login.vue'), meta: { public: true } },
  { path: '/dashboard', component: () => import('../views/Dashboard.vue'), meta: { permission: 'system.read' } },
  { path: '/hosts', component: () => import('../views/Hosts.vue'), meta: { permission: 'site.read' } },
  { path: '/ip-rules', component: () => import('../views/IpRules.vue'), meta: { permission: 'policy.read' } },
  { path: '/url-rules', component: () => import('../views/UrlRules.vue'), meta: { permission: 'policy.read' } },
  { path: '/security-events', component: () => import('../views/SecurityEvents.vue'), meta: { permission: 'site.events' } },
  { path: '/observations', component: () => import('../views/Observations.vue'), meta: { permission: 'site.events' } },
  { path: '/semantic-tuning', component: () => import('../views/SemanticTuning.vue'), meta: { permission: 'policy.read' } },
  { path: '/api-security', component: () => import('../views/ApiSecurity.vue'), meta: { permission: 'site.read' } },
  { path: '/tuning', component: () => import('../views/Tuning.vue'), meta: { permission: 'site.events' } },
  { path: '/custom-rules', component: () => import('../views/CustomRules.vue'), meta: { permission: 'policy.read' } },
  { path: '/certificates', component: () => import('../views/Certificates.vue'), meta: { permission: 'policy.read' } },
  { path: '/cc-protection', component: () => import('../views/CCProtection.vue'), meta: { permission: 'site.read' } },
  { path: '/challenge', component: () => import('../views/ChallengeSettings.vue'), meta: { permission: 'site.read' } },
  { path: '/notifications', component: () => import('../views/Notifications.vue'), meta: { permission: 'system.admin' } },
  { path: '/audit-log', component: () => import('../views/AuditLog.vue'), meta: { permission: 'audit.read' } },
  { path: '/config-drift', component: () => import('../views/ConfigDrift.vue'), meta: { permission: 'policy.read' } },
  { path: '/operations', component: () => import('../views/Operations.vue'), meta: { permission: 'system.read' } },
  { path: '/settings', component: () => import('../views/Settings.vue'), meta: { permission: 'system.read' } },
  { path: '/account', component: () => import('../views/Account.vue') },
  // Access control and tenants
  { path: '/users', component: () => import('../views/Users.vue'), meta: { permission: 'access.admin' } },
  { path: '/teams', component: () => import('../views/Teams.vue'), meta: { permission: 'access.read' } },
  { path: '/tenants', component: () => import('../views/Tenants.vue'), meta: { permission: 'system.admin' } },
  { path: '/approvals', component: () => import('../views/Approvals.vue') },
  // Extensions: WASM plugins & authorized reverse tunnels
  { path: '/plugins', component: () => import('../views/Plugins.vue'), meta: { permission: 'system.read' } },
  { path: '/tunnels', component: () => import('../views/Tunnels.vue'), meta: { permission: 'system.read' } },
  // CrowdSec
  { path: '/crowdsec-settings', component: () => import('../views/CrowdSecSettings.vue'), meta: { permission: 'system.read' } },
  { path: '/crowdsec-decisions', component: () => import('../views/CrowdSecDecisions.vue'), meta: { permission: 'system.read' } },
  { path: '/crowdsec-stats', component: () => import('../views/CrowdSecStats.vue'), meta: { permission: 'system.read' } },
  // Cluster
  { path: '/cluster', component: () => import('../views/ClusterOverview.vue'), meta: { permission: 'system.read' } },
  { path: '/cluster/nodes/:id', component: () => import('../views/ClusterNodeDetail.vue'), meta: { permission: 'system.read' } },
  { path: '/cluster/tokens', component: () => import('../views/ClusterTokens.vue'), meta: { permission: 'system.admin' } },
  { path: '/cluster/sync', component: () => import('../views/ClusterSync.vue'), meta: { permission: 'system.read' } },
  { path: '/cluster/quotas', component: () => import('../views/ClusterQuotas.vue'), meta: { permission: 'system.read' } },
  // Rules and packs
  { path: '/bot-management', component: () => import('../views/BotManagement.vue'), meta: { permission: 'policy.read' } },
  { path: '/rules-management', component: () => import('../views/RulesManagement.vue'), meta: { permission: 'policy.read' } },
  { path: '/rule-packs', component: () => import('../views/RulePacks.vue'), meta: { permission: 'system.read' } },
  { path: '/:pathMatch(.*)*', redirect: '/dashboard' },
]

const router = createRouter({
  history: createWebHashHistory(),
  routes,
})

router.beforeEach(async (to, _from, next) => {
  const auth = useAuthStore()
  if (!to.meta.public && !auth.isLoggedIn) {
    next('/login')
    return
  }
  if (auth.isLoggedIn && !auth.hydrated) {
    await auth.fetchMe()
  }
  if (to.path === '/login' && auth.isLoggedIn) {
    next(auth.defaultRoute())
    return
  }
  const required = to.meta.permission as string | undefined
  if (required && auth.hydrated && !auth.can(required)) {
    const fallback = auth.defaultRoute()
    if (fallback !== to.path) {
      next(fallback)
      return
    }
  }
  next()
})

export default router

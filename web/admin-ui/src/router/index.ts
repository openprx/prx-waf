import { createRouter, createWebHashHistory } from 'vue-router'
import type { RouteRecordRaw } from 'vue-router'
import { useAuthStore } from '../stores/auth'

// Annotated rather than inferred: without it TypeScript widens the array to a
// single object shape, and the redirect-only entries (which carry no
// `component`) then fail to match RouteRecordRedirect. Nothing in CI type-checks
// this file, so the error would only ever have shown up in an editor.
const routes: RouteRecordRaw[] = [
  { path: '/', redirect: '/dashboard' },
  { path: '/login', component: () => import('../views/Login.vue'), meta: { public: true } },
  { path: '/dashboard', component: () => import('../views/Dashboard.vue') },
  { path: '/hosts', component: () => import('../views/Hosts.vue') },
  { path: '/ip-rules', component: () => import('../views/IpRules.vue') },
  { path: '/url-rules', component: () => import('../views/UrlRules.vue') },
  { path: '/security-events', component: () => import('../views/SecurityEvents.vue') },
  { path: '/observations', component: () => import('../views/Observations.vue') },
  { path: '/semantic-tuning', component: () => import('../views/SemanticTuning.vue') },
  { path: '/api-security', component: () => import('../views/ApiSecurity.vue') },
  { path: '/tuning', component: () => import('../views/Tuning.vue') },
  { path: '/custom-rules', component: () => import('../views/CustomRules.vue') },
  { path: '/certificates', component: () => import('../views/Certificates.vue') },
  { path: '/cc-protection', component: () => import('../views/CCProtection.vue') },
  { path: '/notifications', component: () => import('../views/Notifications.vue') },
  { path: '/audit-log', component: () => import('../views/AuditLog.vue') },
  { path: '/config-drift', component: () => import('../views/ConfigDrift.vue') },
  { path: '/settings', component: () => import('../views/Settings.vue') },
  { path: '/account', component: () => import('../views/Account.vue') },
  // C01 access control: accounts, teams with their sites, two-person approval.
  { path: '/users', component: () => import('../views/Users.vue') },
  { path: '/teams', component: () => import('../views/Teams.vue') },
  { path: '/approvals', component: () => import('../views/Approvals.vue') },
  // Phase 6: CrowdSec
  { path: '/crowdsec-settings', component: () => import('../views/CrowdSecSettings.vue') },
  { path: '/crowdsec-decisions', component: () => import('../views/CrowdSecDecisions.vue') },
  { path: '/crowdsec-stats', component: () => import('../views/CrowdSecStats.vue') },
  // Phase 8: Cluster
  { path: '/cluster', component: () => import('../views/ClusterOverview.vue') },
  { path: '/cluster/nodes/:id', component: () => import('../views/ClusterNodeDetail.vue') },
  { path: '/cluster/tokens', component: () => import('../views/ClusterTokens.vue') },
  { path: '/cluster/sync', component: () => import('../views/ClusterSync.vue') },
  // Phase 7 rule management: `/bot-management` is routed again now that
  // `/api/bot-patterns` exists and `checks/bot.rs` reads a hot-reloadable store.
  { path: '/bot-management', component: () => import('../views/BotManagement.vue') },
  // Phase 7 stage 2: `/rules-management` is routed again now that
  // `/api/rules/registry` and `/api/rules/overrides` exist and read/write the
  // live `waf_engine::OWASPCheck` registry and its override layer.
  { path: '/rules-management', component: () => import('../views/RulesManagement.vue') },
  // `/rule-sources` stays unrouted: it calls `/api/rule-sources`, which does not
  // exist — there is no external-source subsystem behind it. The view remains
  // in `src/views/` — this removes the entry, not the work. An old bookmark
  // lands on the catch-all below instead of a blank page.
  { path: '/:pathMatch(.*)*', redirect: '/dashboard' },
]

const router = createRouter({
  history: createWebHashHistory(),
  routes,
})

router.beforeEach((to, _from, next) => {
  const auth = useAuthStore()
  if (!to.meta.public && !auth.isLoggedIn) {
    next('/login')
  } else if (to.path === '/login' && auth.isLoggedIn) {
    next('/dashboard')
  } else {
    next()
  }
})

export default router

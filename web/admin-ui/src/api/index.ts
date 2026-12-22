import axios from 'axios'
import { ref } from 'vue'

const api = axios.create({
  baseURL: '/',
  timeout: 15000,
})

// Attach JWT token to every request
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('access_token')
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

// Requests whose 401 is an answer for the form that sent it, not an expired
// session: a wrong password or two-factor code on the login page must stay on
// that page (and keep the second-factor step) instead of reloading it.
const ANSWERS_401_ITSELF = ['/api/auth/login', '/api/auth/oidc/callback', '/api/account/password']

/**
 * Set when the server held a change for a second person's approval (202 with
 * `approval_required`); the layout shows it until dismissed.
 */
export const approvalNotice = ref<string | null>(null)

/**
 * Tracks the server `X-PRX-Build-Id` header so upgrades prompt a cache-busted reload.
 */
export const serverBuildId = ref<string | null>(null)
export const upgradeAvailable = ref(false)

// Auto-logout on 401 and detect build upgrades
api.interceptors.response.use(
  (r) => {
    const incomingBuild = r.headers?.['x-prx-build-id']
    if (typeof incomingBuild === 'string' && incomingBuild.length > 0) {
      if (serverBuildId.value && serverBuildId.value !== incomingBuild) {
        upgradeAvailable.value = true
      }
      serverBuildId.value = incomingBuild
    }
    if (r.status === 202 && r.data?.approval_required) {
      approvalNotice.value = r.data?.data?.id ?? ''
    }
    return r
  },
  (err) => {
    const url: string = err.config?.url || ''
    if (err.response?.status === 401 && !ANSWERS_401_ITSELF.includes(url)) {
      localStorage.removeItem('access_token')
      localStorage.removeItem('refresh_token')
      window.location.href = '/ui/#/login'
    }
    return Promise.reject(err)
  }
)

export default api

// ─── Auth ─────────────────────────────────────────────────────────────────────
export const authApi = {
  login: (username: string, password: string, totpCode?: string) =>
    api.post('/api/auth/login', totpCode ? { username, password, totp_code: totpCode } : { username, password }),
  logout: (refreshToken: string) =>
    api.post('/api/auth/logout', { refresh_token: refreshToken }),
  refresh: (refreshToken: string) =>
    api.post('/api/auth/refresh', { refresh_token: refreshToken }),
  me: () => api.get('/api/auth/me'),
}

// ─── Single sign-on (OIDC) ────────────────────────────────────────────────────
export const oidcApi = {
  info: () => api.get('/api/auth/oidc'),
  start: () => api.post('/api/auth/oidc/start'),
  callback: (code: string, state: string) => api.post('/api/auth/oidc/callback', { code, state }),
}

// ─── Accounts, teams and approvals (access control) ──────────────────────────
export interface AdminUser {
  id: string
  username: string
  email: string | null
  role: string
  is_active: boolean
  totp_enabled: boolean
  auth_source: 'local' | 'oidc'
  oidc_issuer: string | null
  last_login: string | null
  created_at: string
}

export interface TeamMember {
  team_id: string
  user_id: string
  username: string
  role: string
  source: 'local' | 'oidc'
}

export interface Team {
  id: string
  name: string
  description: string | null
  members: TeamMember[]
  sites: string[]
}

export interface Approval {
  id: string
  action: string
  method: string
  path: string
  host_code: string | null
  body: string | null
  requested_by_name: string
  requested_ip: string | null
  status: string
  decided_by_name: string | null
  decided_at: string | null
  decision_note: string | null
  result_status: number | null
  executed_at: string | null
  created_at: string
  expires_at: string
  may_decide: boolean
}

/** Global roles, weakest first; `member` holds no global right. */
export const GLOBAL_ROLES = ['member', 'viewer', 'operator', 'site_admin', 'admin'] as const
/** Roles a team member holds on the team's sites. */
export const TEAM_ROLES = ['viewer', 'operator', 'site_admin'] as const

export const accessApi = {
  me: () => api.get('/api/auth/me'),
  matrix: () => api.get('/api/access/matrix'),
  changePassword: (current_password: string, new_password: string) =>
    api.post('/api/account/password', { current_password, new_password }),
  listUsers: () => api.get('/api/users'),
  createUser: (username: string, email?: string) => api.post('/api/users', { username, email }),
  updateUser: (id: string, body: { email?: string; role?: string; is_active?: boolean }) =>
    api.put(`/api/users/${id}`, body),
  deleteUser: (id: string) => api.delete(`/api/users/${id}`),
  resetPassword: (id: string) => api.post(`/api/users/${id}/password`),
  listTeams: () => api.get('/api/teams'),
  createTeam: (name: string, description?: string) => api.post('/api/teams', { name, description }),
  updateTeam: (id: string, body: { name?: string; description?: string }) => api.put(`/api/teams/${id}`, body),
  deleteTeam: (id: string) => api.delete(`/api/teams/${id}`),
  putMember: (teamId: string, userId: string, role: string) =>
    api.put(`/api/teams/${teamId}/members/${userId}`, { role }),
  deleteMember: (teamId: string, userId: string) => api.delete(`/api/teams/${teamId}/members/${userId}`),
  putSite: (teamId: string, hostCode: string) =>
    api.put(`/api/teams/${teamId}/sites/${encodeURIComponent(hostCode)}`),
  deleteSite: (teamId: string, hostCode: string) =>
    api.delete(`/api/teams/${teamId}/sites/${encodeURIComponent(hostCode)}`),
  listApprovals: (status?: string) => api.get('/api/approvals', { params: { status: status || undefined } }),
  approve: (id: string, note?: string) => api.post(`/api/approvals/${id}/approve`, note ? { note } : {}),
  reject: (id: string, note?: string) => api.post(`/api/approvals/${id}/reject`, note ? { note } : {}),
  cancel: (id: string) => api.post(`/api/approvals/${id}/cancel`, {}),
}

// ─── Account: two-factor authentication ───────────────────────────────────────
// `enable` and `disable` revoke every refresh token of the account and answer
// with a fresh token pair for this session, which the caller must store.
export const accountApi = {
  changePassword: (current_password: string, new_password: string) =>
    api.post('/api/account/password', { current_password, new_password }),
  totpStatus: () => api.get('/api/account/totp'),
  totpSetup: () => api.post('/api/account/totp/setup'),
  totpVerify: (code: string) => api.post('/api/account/totp/verify', { code }),
  totpCancel: () => api.post('/api/account/totp/cancel'),
  totpDisable: (body: { code?: string; password?: string }) => api.post('/api/account/totp/disable', body),
  // Admin only: clear another account's two-factor setup (recovery).
  totpReset: (username: string) => api.post('/api/admin/users/totp-reset', { username }),
}

// ─── Hosts ────────────────────────────────────────────────────────────────────
export const hostsApi = {
  list: () => api.get('/api/hosts'),
  get: (id: string) => api.get(`/api/hosts/${id}`),
  create: (data: any) => api.post('/api/hosts', data),
  update: (id: string, data: any) => api.put(`/api/hosts/${id}`, data),
  delete: (id: string) => api.delete(`/api/hosts/${id}`),
}

// ─── IP Rules ─────────────────────────────────────────────────────────────────
export const ipRulesApi = {
  listAllow: (hostCode?: string) => api.get('/api/allow-ips', { params: { host_code: hostCode } }),
  createAllow: (data: any) => api.post('/api/allow-ips', data),
  deleteAllow: (id: string) => api.delete(`/api/allow-ips/${id}`),
  listBlock: (hostCode?: string) => api.get('/api/block-ips', { params: { host_code: hostCode } }),
  createBlock: (data: any) => api.post('/api/block-ips', data),
  deleteBlock: (id: string) => api.delete(`/api/block-ips/${id}`),
}

// ─── URL Rules ────────────────────────────────────────────────────────────────
export const urlRulesApi = {
  listAllow: (hostCode?: string) => api.get('/api/allow-urls', { params: { host_code: hostCode } }),
  createAllow: (data: any) => api.post('/api/allow-urls', data),
  deleteAllow: (id: string) => api.delete(`/api/allow-urls/${id}`),
  listBlock: (hostCode?: string) => api.get('/api/block-urls', { params: { host_code: hostCode } }),
  createBlock: (data: any) => api.post('/api/block-urls', data),
  deleteBlock: (id: string) => api.delete(`/api/block-urls/${id}`),
}

// ─── Security Events ──────────────────────────────────────────────────────────
export const eventsApi = {
  listAttackLogs: (params?: any) => api.get('/api/attack-logs', { params }),
  listSecurityEvents: (params?: any) => api.get('/api/security-events', { params }),
  labelSecurityEvent: (id: string, label: 'true_positive' | 'false_positive', note = '') =>
    api.put(`/api/security-events/${id}/label`, { label, note }),
  unlabelSecurityEvent: (id: string) => api.delete(`/api/security-events/${id}/label`),
}

// ─── Semantic Observations (Lane 2 shadow telemetry) ──────────────────────────
export interface ObservationSignal {
  detector?: string | null
  attack?: string | null
  field?: string | null
  scope?: string | null
  confidence?: number | null
  rule_key?: string | null
  provenance?: string | null
}
export interface Observation {
  id: string
  host_code: string
  client_ip: string
  req_id: string
  scope: string
  request_score: number
  recommendation: string
  degraded: boolean
  exhausted: boolean
  pipeline: string
  schema_version: number
  created_at: string
  signals: ObservationSignal[]
}
export interface LabeledCount {
  label: string
  count: number
}
export interface ObservationFilters {
  host_code?: string
  attack?: string
  rule_key?: string
  min_score?: number
  from?: string
  to?: string
  page?: number
  page_size?: number
}
export const observationsApi = {
  list: (params?: ObservationFilters) => api.get('/api/observations', { params }),
  stats: (hours?: number) => api.get('/api/observations/stats', { params: { hours } }),
}

// ─── API contract (C02) ────────────────────────────────────────────────────────

export type ApiSchemaMode = 'off' | 'observe' | 'enforce'
export interface ApiRouteMode {
  method: string
  path: string
  mode: ApiSchemaMode
}
export interface ApiPolicy {
  spec_id: number | null
  inventory: boolean
  default_mode: ApiSchemaMode
  unknown_endpoint: ApiSchemaMode
  routes: ApiRouteMode[]
}
export interface ApiSiteRow {
  host_code: string
  host: string
  log_only_mode: boolean
  policy_version: number | null
  policy: ApiPolicy | null
  spec: { title: string; api_version: string; openapi: string; operations: number; base_path: string } | null
  enforcing: boolean
}
export interface ApiUnsupported {
  pointer: string
  feature: string
}
export interface ApiSpecSummary {
  id: number
  version: number
  title: string
  api_version: string
  openapi: string
  source_format: string
  base_path: string | null
  sha256: string
  operations: number
  unsupported: ApiUnsupported[]
  note: string
  created_by: string
  created_at: string
}
export interface ApiOperation {
  method: string
  path: string
  operation_id: string | null
  path_params: string[]
  query: string[]
  headers: string[]
  body: string[] | null
  body_required: boolean
}
export interface ApiPolicyVersion {
  id: number
  host_code: string
  parent_id: number
  spec_id: number | null
  policy: ApiPolicy
  action: string
  reason: string
  created_by: string
  rolled_back_to: number | null
  created_at: string
}
export interface ApiSiteDetail {
  host_code: string
  version: ApiPolicyVersion | null
  applied_version: number | null
  policy: ApiPolicy
  spec: ApiSpecSummary | null
  operations: { operation: ApiOperation; mode: ApiSchemaMode }[]
  stale_routes: ApiRouteMode[]
}
export interface ApiImportReport {
  openapi: string
  title: string
  api_version: string
  base_path: string
  source_format: string
  operations: ApiOperation[]
  unsupported: ApiUnsupported[]
  unsupported_not_listed: number
}
export interface ApiInventoryRoute {
  method: string
  route: string
  documented: boolean
  hits: number
  violations: number
  first_seen: string
  last_seen: string
}
export interface ApiInventory {
  window_hours: number
  has_spec: boolean
  inventory: boolean
  flush_interval_secs: number
  routes: ApiInventoryRoute[]
  undocumented: number
  documented_unseen: { method: string; route: string }[]
}
export interface ApiModeChange {
  default_mode?: ApiSchemaMode
  unknown_endpoint?: ApiSchemaMode
  inventory?: boolean
  routes?: ApiRouteMode[]
}
export interface ApiImportRequest {
  document: string
  format?: string
  base_path?: string
  note?: string
  activate?: boolean
  reason?: string
}

const apiSec = (code: string) => `/api/api-security/${encodeURIComponent(code)}`

export const apiSecurityApi = {
  sites: () => api.get('/api/api-security'),
  site: (code: string) => api.get(apiSec(code)),
  versions: (code: string, limit = 50) => api.get(`${apiSec(code)}/versions`, { params: { limit } }),
  specs: (code: string, limit = 50) => api.get(`${apiSec(code)}/specs`, { params: { limit } }),
  spec: (code: string, id: number) => api.get(`${apiSec(code)}/specs/${id}`),
  validate: (code: string, body: ApiImportRequest) => api.post(`${apiSec(code)}/specs/validate`, body, { timeout: 60000 }),
  importSpec: (code: string, body: ApiImportRequest) => api.post(`${apiSec(code)}/specs`, body, { timeout: 60000 }),
  activate: (code: string, specId: number, reason: string) =>
    api.post(`${apiSec(code)}/activate`, { spec_id: specId, reason }),
  setModes: (code: string, change: ApiModeChange, reason: string) =>
    api.post(`${apiSec(code)}/modes`, { ...change, reason }),
  enforce: (code: string, change: ApiModeChange, reason: string) =>
    api.post(`${apiSec(code)}/enforce`, { ...change, reason }),
  rollback: (code: string, toVersion: number | null, reason: string) =>
    api.post(`${apiSec(code)}/rollback`, toVersion === null ? { reason } : { to_version: toVersion, reason }),
  inventory: (code: string, hours: number) => api.get(`${apiSec(code)}/inventory`, { params: { hours } }),
}

// ─── Assisted tuning (C06) ─────────────────────────────────────────────────────

export type TuningStatus = 'open' | 'applied' | 'dismissed' | 'reverted'
export type TuningKind = 'crs_rule_override' | 'custom_rule_narrow' | 'api_add_route'
export interface TuningSuggestion {
  id: string
  host_code: string
  kind: TuningKind
  fingerprint: string
  status: TuningStatus
  title: string
  evidence: Record<string, any>
  impact: Record<string, any>
  change: Record<string, any>
  advisor_note: string | null
  applied: Record<string, any> | null
  decided_by: string | null
  decided_at: string | null
  reason: string
  created_at: string
  updated_at: string
}
export interface TuningFilters {
  host_code?: string
  status?: string
  kind?: string
  page?: number
  page_size?: number
}

export const tuningApi = {
  list: (params: TuningFilters) => api.get('/api/tuning/suggestions', { params }),
  get: (id: string) => api.get(`/api/tuning/suggestions/${id}`),
  generate: (hostCode: string | null) =>
    api.post('/api/tuning/generate', hostCode ? { host_code: hostCode } : {}, { timeout: 120000 }),
  apply: (id: string, reason: string) => api.post(`/api/tuning/suggestions/${id}/apply`, { reason }),
  dismiss: (id: string, reason: string) => api.post(`/api/tuning/suggestions/${id}/dismiss`, { reason }),
  revert: (id: string, reason: string) => api.post(`/api/tuning/suggestions/${id}/revert`, { reason }),
}

// ─── Semantic policy tuning (B05) ─────────────────────────────────────────────
// Reads need a login; labels, the preview, stage and rollback are admin-only.
export interface SemanticPolicyEntry {
  host_code: string
  family: string
  mode: string
  rollout_bps: number
}
export interface SemanticPolicyVersion {
  id: number
  parent_id: number
  action: string
  reason: string
  created_by: string
  rolled_back_to: number | null
  created_at: string
  entries: SemanticPolicyEntry[]
}
export interface SemanticSite {
  code: string
  host: string
  log_only_mode: boolean
}
export interface SemanticPolicyState {
  version: number
  applied_version: number
  entries: SemanticPolicyEntry[]
  lane: {
    enabled: boolean
    enforcement_mode: string
    rollout_bps: number
    enforcement_overrides: { family: string; mode: string }[]
  }
  families: string[]
  modes: string[]
  sites: SemanticSite[]
}
export interface SemanticHit {
  id: string
  host_code: string
  client_ip: string
  req_id: string
  scope: string
  request_score: number
  recommendation: string
  degraded: boolean
  family: string | null
  enforce_safe: boolean | null
  effective_action: string | null
  outcome: 'shadow' | 'enforced'
  label: string | null
  label_note: string | null
  labelled_by: string | null
  labelled_at: string | null
  created_at: string
  signals: ObservationSignal[]
}
export interface SemanticHitFilters {
  host_code?: string
  family?: string
  label?: string
  outcome?: string
  hours?: number
  page?: number
  page_size?: number
}
export interface SemanticSummaryRow {
  host_code: string
  family: string
  hits: number
  recommended_block: number
  enforced: number
  shadow: number
  true_positive: number
  false_positive: number
  precision: number | null
  mode: string
  rollout_bps: number
}
export interface SemanticStageChange {
  family: string
  mode: string
  rollout_bps: number
  sites: string[]
}
export interface SemanticReplayGroup {
  host_code: string
  family: string
  rows: number
  to_block: number
  to_log: number
  to_none: number
  false_positive_to_block: number
  true_positive_unblocked: number
}
export interface SemanticPreview {
  from_version: number
  candidate_entries: SemanticPolicyEntry[]
  window_hours: number
  lane_runs: boolean
  assumptions: string[]
  report: {
    rows: number
    approximated_rows: number
    changed: number
    transitions: Record<string, number>
    blocks_now: number
    blocks_candidate: number
    groups: SemanticReplayGroup[]
    samples: { id: string; host_code: string; family: string | null; from: string; to: string; label: string | null; created_at: string }[]
  }
}
export const semanticPolicyApi = {
  get: () => api.get('/api/semantic-policy'),
  versions: (limit = 50) => api.get('/api/semantic-policy/versions', { params: { limit } }),
  hits: (params: SemanticHitFilters) => api.get('/api/semantic-policy/hits', { params }),
  summary: (hostCode: string | undefined, hours: number) =>
    api.get('/api/semantic-policy/summary', { params: { host_code: hostCode || undefined, hours } }),
  label: (id: string, label: string, note: string) =>
    api.put(`/api/semantic-policy/hits/${id}/label`, { label, note }),
  unlabel: (id: string) => api.delete(`/api/semantic-policy/hits/${id}/label`),
  previewChange: (change: SemanticStageChange, hours: number) =>
    api.post('/api/semantic-policy/preview', { change, hours }),
  previewVersion: (version: number, hours: number) =>
    api.post('/api/semantic-policy/preview', { version, hours }),
  stage: (change: SemanticStageChange, reason: string) =>
    api.post('/api/semantic-policy/stage', { ...change, reason }),
  rollback: (toVersion: number | null, reason: string) =>
    api.post('/api/semantic-policy/rollback', { to_version: toVersion ?? undefined, reason }),
}

// ─── Custom Rules ─────────────────────────────────────────────────────────────
// `update` takes the complete definition plus `expected_version`: a stale
// version is a 409, an invalid rule a 400 with the validator's message, and an
// unchanged definition answers `changed: false` without a write. `dryRun`
// validates a definition and evaluates it against a sample request without
// storing anything.
export const customRulesApi = {
  list: (hostCode?: string) => api.get('/api/custom-rules', { params: { host_code: hostCode } }),
  create: (data: any) => api.post('/api/custom-rules', data),
  update: (id: string, data: any, expectedVersion: number) =>
    api.put(`/api/custom-rules/${id}`, { ...data, expected_version: expectedVersion }),
  dryRun: (rule: any, request: any) => api.post('/api/custom-rules/dry-run', { rule, request }),
  delete: (id: string) => api.delete(`/api/custom-rules/${id}`),
}

// ─── Bot Detection ────────────────────────────────────────────────────────────
// All five routes are admin-only, reads included: the list is a detection
// signature set plus every whitelist that lets a request skip bot detection.
export interface BotPattern {
  /** Numeric row id for operator patterns; the rule id string for built-ins. */
  id: number | string
  /** Detection id as it appears in security events (`BOT-007`, `BOT-USER-3`). */
  rule_id?: string
  name: string
  pattern: string
  action: string
  description?: string | null
  enabled: boolean
  source: 'builtin' | 'user'
  category: 'good' | 'bad' | 'user'
  created_at?: string
  updated_at?: string
}
export interface BotPatternLimits {
  max_user_patterns: number
  max_pattern_len: number
  max_name_len: number
}
export interface BotPatternList {
  builtin: BotPattern[]
  user: BotPattern[]
  /** What the request path is running now — disabled rows are excluded. */
  active_user_patterns: number
  limits: BotPatternLimits
}
export interface BotTestMatch {
  id: string
  name: string
  action: string
  source: 'builtin' | 'user'
}
export interface BotTestResult {
  user_agent: string
  verdict: 'allow' | 'block' | 'no-match'
  matches: BotTestMatch[]
}
export const botPatternsApi = {
  list: () => api.get('/api/bot-patterns'),
  create: (data: { name: string; pattern: string; action: string; description?: string }) =>
    api.post('/api/bot-patterns', data),
  update: (id: number, data: Partial<{ name: string; pattern: string; action: string; description: string; enabled: boolean }>) =>
    api.put(`/api/bot-patterns/${id}`, data),
  delete: (id: number) => api.delete(`/api/bot-patterns/${id}`),
  /** Evaluate a UA with the engine's own matcher (JS RegExp cannot parse `(?i)`). */
  test: (userAgent: string) => api.get('/api/bot-patterns/test', { params: { user_agent: userAgent } }),
}

// ─── OWASP CRS Rule Registry & Overrides ──────────────────────────────────────
// The registry is read straight from the live `waf_engine::OWASPCheck` — what is
// listed here is exactly what the request path walks, for the queried scope.
// Overrides are strictly subtractive (disable, or downgrade to log-only); there
// is no way to add a rule or escalate one to an unconditional deny here.
export interface RejectedRule {
  rule_id: string
  source: string
  reason: string
}
export interface SourceLoadError {
  source: string
  error: string
}
export interface RegistrySummary {
  declared: number
  enforced: number
  request_rules: number
  response_rules: number
  rejected: number
  rejected_rules: RejectedRule[]
  source_errors: SourceLoadError[]
  severity_defaulted: string[]
  action_defaulted: string[]
  used_embedded_fallback: boolean
  degraded: boolean
  /** Overrides in this scope that switch a rule off entirely — a hole, not a tuning knob. */
  disabled: number
  log_only: number
}
export interface RuleDescriptor {
  id: string
  crs_id: number
  name: string
  category: string
  source: string
  severity: string
  score: number
  paranoia: number
  phase: 'request' | 'response'
  declared_action: string
  /** What the request path does with a match in this scope, after overrides. */
  effective_action: 'score' | 'deny' | 'log' | 'disabled'
  state: 'active' | 'disabled' | 'log_only'
  enabled: boolean
  overridden: boolean
}
export interface RulesRegistry {
  scope: { host_code: string | null }
  summary: RegistrySummary
  rules: RuleDescriptor[]
}
export interface RuleOverride {
  id: number
  rule_id: string
  host_code: string | null
  enabled: boolean | null
  action_override: string | null
  note: string | null
  /** `false` = this override names a rule this build does not load; it is inert. */
  known_rule: boolean
  state: 'active' | 'disabled' | 'log_only' | 'invalid'
  created_at: string
  updated_at: string
}
export interface CreateRuleOverrideReq {
  rule_id: string
  host_code?: string | null
  enabled?: boolean | null
  action_override?: string | null
  note?: string | null
}
export interface UpdateRuleOverrideReq {
  enabled?: boolean | null
  action_override?: string | null
  note?: string | null
}
export interface RuleOverrideResult {
  success: boolean
  data: RuleOverride
  applied: boolean
  warning: string | null
}
export interface ReloadRulesReport {
  applied: number
  disabled: number
  log_only: number
  hosts: number
  unknown_rule_ids: string[]
  enforced_rules: number
}
export const rulesApi = {
  /** `host` omitted = the global layer; a host code narrows to what applies there. */
  registry: (host?: string) => api.get('/api/rules/registry', { params: { host } }),
  overrides: () => api.get('/api/rules/overrides'),
  createOverride: (data: CreateRuleOverrideReq) => api.post('/api/rules/overrides', data),
  updateOverride: (id: number, data: UpdateRuleOverrideReq) => api.put(`/api/rules/overrides/${id}`, data),
  deleteOverride: (id: number) => api.delete(`/api/rules/overrides/${id}`),
  reload: () => api.post('/api/rules/reload'),
}

// ─── Certificates ─────────────────────────────────────────────────────────────
export const certsApi = {
  list: (hostCode?: string) => api.get('/api/certificates', { params: { host_code: hostCode } }),
  upload: (data: any) => api.post('/api/certificates', data),
  delete: (id: string) => api.delete(`/api/certificates/${id}`),
}

// ─── CC Protection ────────────────────────────────────────────────────────────
// Interactive challenge settings of one site (B07).
export const challengeApi = {
  get: (hostCode: string, signal?: AbortSignal) =>
    api.get(`/api/challenge/${encodeURIComponent(hostCode)}`, { signal }),
  put: (hostCode: string, data: any) => api.put(`/api/challenge/${encodeURIComponent(hostCode)}`, data),
  stats: (hostCode: string, signal?: AbortSignal) =>
    api.get(`/api/challenge/${encodeURIComponent(hostCode)}/stats`, { signal }),
}

export const ccApi = {
  getHotlink: (hostCode: string, signal?: AbortSignal) =>
    api.get('/api/hotlink-config', { params: { host_code: hostCode }, signal }),
  upsertHotlink: (data: any) => api.post('/api/hotlink-config', data),
  listBackends: (hostCode?: string) => api.get('/api/lb-backends', { params: { host_code: hostCode } }),
  liveBackends: (hostCode?: string) => api.get('/api/lb-backends/live', { params: { host_code: hostCode } }),
  createBackend: (data: any) => api.post('/api/lb-backends', data),
  deleteBackend: (id: string) => api.delete(`/api/lb-backends/${id}`),
  // Sites whose rate-limit policies can be read, each with its `source`
  // (`database`, or `config_file`, which is read-only).
  listRateLimitSites: () => api.get('/api/rate-limits'),
  // Rate-limit policies of one site (B06); secrets come back masked.
  getRateLimits: (hostCode: string, signal?: AbortSignal) =>
    api.get(`/api/rate-limits/${encodeURIComponent(hostCode)}`, { signal }),
  previewRateLimits: (hostCode: string, data: any) =>
    api.post(`/api/rate-limits/${encodeURIComponent(hostCode)}/preview`, data),
  putRateLimits: (hostCode: string, data: any) => api.put(`/api/rate-limits/${encodeURIComponent(hostCode)}`, data),
}

// ─── Statistics ───────────────────────────────────────────────────────────────
export const statsApi = {
  overview: () => api.get('/api/stats/overview'),
  timeseries: (params?: any) => api.get('/api/stats/timeseries', { params }),
}

// ─── Notifications ────────────────────────────────────────────────────────────
export const notifApi = {
  list: (hostCode?: string) => api.get('/api/notifications', { params: { host_code: hostCode } }),
  create: (data: any) => api.post('/api/notifications', data),
  delete: (id: string) => api.delete(`/api/notifications/${id}`),
  log: () => api.get('/api/notifications/log'),
  test: (id: string) => api.post(`/api/notifications/${id}/test`),
}

// ─── Admin audit trail ────────────────────────────────────────────────────────
export interface AuditLogEntry {
  id: number
  admin_username: string | null
  action: string
  resource_type: string | null
  resource_id: string | null
  detail: { status?: number; outcome?: string } | null
  ip_addr: string | null
  created_at: string
}
export interface AuditLogFilters {
  admin_username?: string
  action?: string
  page?: number
  page_size?: number
}
export const auditApi = {
  list: (params?: AuditLogFilters) => api.get('/api/audit-log', { params }),
}

// ─── Status ───────────────────────────────────────────────────────────────────
export const systemApi = {
  status: () => api.get('/api/status'),
  reload: () => api.post('/api/reload'),
  // Features that do not act on traffic yet, with what they really do (A06).
  features: () => api.get('/api/system/features'),
}

export interface FeatureStatus {
  key: string
  name: string
  state: 'experimental' | 'not_implemented'
  applied_to_traffic: boolean
  summary: string
  next_step: string
}

// ─── CrowdSec ─────────────────────────────────────────────────────────────────
// Reads are login-gated, mutations are admin-only; both need the JWT, so every
// call goes through `api` and picks up the auth interceptor.
export interface CrowdSecDecision {
  id: number
  origin: string
  scope: string
  value: string
  type_: string
  scenario: string
  duration?: string
}
export interface CrowdSecTestReq {
  lapi_url: string
  api_key?: string
}
export interface CrowdSecConfigReq {
  enabled: boolean
  mode: string
  lapi_url: string
  update_frequency_secs: number
  fallback_action: string
  api_key?: string
  appsec_endpoint?: string
  appsec_key?: string
}
export const crowdsecApi = {
  status: () => api.get('/api/crowdsec/status'),
  stats: () => api.get('/api/crowdsec/stats'),
  getConfig: () => api.get('/api/crowdsec/config'),
  updateConfig: (data: CrowdSecConfigReq) => api.put('/api/crowdsec/config', data),
  listDecisions: () => api.get('/api/crowdsec/decisions'),
  deleteDecision: (id: number) => api.delete(`/api/crowdsec/decisions/${id}`),
  test: (data: CrowdSecTestReq) => api.post('/api/crowdsec/test', data),
}

// ─── Declarative configuration (C03) ─────────────────────────────────────────
export interface ConfigRevision {
  id: number
  sha256: string
  name: string
  revision: string
  prune: boolean
  summary: Record<string, number>
  applied_by: string
  created_at: string
}
export interface ConfigChange {
  kind: string
  key: string
  op: 'create' | 'update' | 'delete'
  fields?: string[]
}
export interface ConfigDriftReport {
  revision: ConfigRevision | null
  in_sync: boolean | null
  summary: { create: number; update: number; delete: number; unchanged: number } | null
  plan: { changes: ConfigChange[]; unchanged: number; conflicts?: string[] } | null
}
export const configApi = {
  drift: () => api.get('/api/config/drift'),
  revisions: (limit = 20) => api.get('/api/config/revisions', { params: { limit } }),
}

// ─── Cluster ──────────────────────────────────────────────────────────────────
export const clusterApi = {
  status: () => api.get('/api/cluster/status'),
  leader: () => api.get('/api/cluster/leader'),
  quotas: () => api.get('/api/cluster/quotas'),
  policy: () => api.get('/api/cluster/policy'),
  outbox: () => api.get('/api/cluster/policy/outbox'),
  reconcile: () => api.post('/api/cluster/policy/reconcile'),
  rollbackPreview: (kind: string) => api.get(`/api/cluster/policy/${encodeURIComponent(kind)}/rollback-preview`),
  rollback: (kind: string) => api.post(`/api/cluster/policy/${encodeURIComponent(kind)}/rollback`),
  listNodes: () => api.get('/api/cluster/nodes'),
  getNode: (id: string) => api.get(`/api/cluster/nodes/${id}`),
  generateToken: (ttl_ms?: number) => api.post('/api/cluster/token', { ttl_ms }),
  removeNode: (node_id: string) => api.post('/api/cluster/nodes/remove', { node_id }),
}

// ─── Rule Packs ───────────────────────────────────────────────────────────────
export const rulePacksApi = {
  list: () => api.get('/api/rule-packs'),
  approve: (digest: string) => api.post(`/api/rule-packs/${encodeURIComponent(digest)}/approve`),
  canary: (digest: string, payload: { percent?: number; sites?: string[] }) =>
    api.post(`/api/rule-packs/${encodeURIComponent(digest)}/canary`, payload),
  promoteCanary: () => api.post('/api/rule-packs/canary/promote'),
  abortCanary: () => api.post('/api/rule-packs/canary/abort'),
  rollback: () => api.post('/api/rule-packs/rollback'),
  listSources: () => api.get('/api/rule-packs/sources'),
  addSource: (data: any) => api.post('/api/rule-packs/sources', data),
  removeSource: (name: string) => api.delete(`/api/rule-packs/sources/${encodeURIComponent(name)}`),
}

// ─── WASM Plugins ─────────────────────────────────────────────────────────────
export const pluginsApi = {
  list: () => api.get('/api/plugins'),
  upload: (data: {
    name: string
    version?: string
    description?: string
    author?: string
    enabled?: boolean
    host_codes?: string[]
    failure_policy?: 'fail_open' | 'fail_closed'
    max_memory_bytes?: number
    max_exec_ms?: number
    wasm_base64: string
  }) => api.post('/api/plugins', data),
  update: (id: string, data: any) => api.put(`/api/plugins/${encodeURIComponent(id)}`, data),
  enable: (id: string) => api.post(`/api/plugins/${encodeURIComponent(id)}/enable`),
  disable: (id: string) => api.post(`/api/plugins/${encodeURIComponent(id)}/disable`),
  delete: (id: string) => api.delete(`/api/plugins/${encodeURIComponent(id)}`),
}

// ─── Reverse Tunnels ──────────────────────────────────────────────────────────
export const tunnelsApi = {
  list: () => api.get('/api/tunnels'),
  create: (data: {
    name: string
    host_code?: string
    target_host: string
    target_port: number
    max_concurrent_streams?: number
    request_timeout_ms?: number
  }) => api.post('/api/tunnels', data),
  enable: (id: string) => api.post(`/api/tunnels/${encodeURIComponent(id)}/enable`),
  disable: (id: string) => api.post(`/api/tunnels/${encodeURIComponent(id)}/disable`),
  revoke: (id: string, reason?: string) => api.post(`/api/tunnels/${encodeURIComponent(id)}/revoke`, { reason }),
  delete: (id: string) => api.delete(`/api/tunnels/${encodeURIComponent(id)}`),
}

// ─── Tenants ──────────────────────────────────────────────────────────────────
export const tenantsApi = {
  list: () => api.get('/api/tenants'),
  create: (data: { slug: string; name: string; max_hosts?: number; max_custom_rules?: number; max_plugins?: number; max_tunnels?: number }) =>
    api.post('/api/tenants', data),
  update: (id: string, data: any) => api.put(`/api/tenants/${encodeURIComponent(id)}`, data),
  delete: (id: string) => api.delete(`/api/tenants/${encodeURIComponent(id)}`),
  migrationCheck: () => api.get('/api/tenants/migration-check'),
}

// ─── Operations / Change Receipts ─────────────────────────────────────────────
export const operationsApi = {
  list: (params?: { resource_kind?: string; status?: string; limit?: number }) =>
    api.get('/api/operations', { params }),
  get: (id: string) => api.get(`/api/operations/${encodeURIComponent(id)}`),
}

// ─── Tuning Effectiveness & Notification Replay ───────────────────────────────
export const tuningEffectivenessApi = {
  get: (windowHours?: number) =>
    api.get('/api/tuning/effectiveness', { params: windowHours ? { window_hours: windowHours } : undefined }),
}

export const notificationReplayApi = {
  replay: (id: string) => api.post(`/api/notifications/log/${encodeURIComponent(id)}/replay`),
}

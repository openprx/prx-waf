import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { authApi } from '../api'

export interface UserProfile {
  id: string
  username: string
  email: string | null
  role: string
  auth_source: 'local' | 'oidc'
  totp_enabled: boolean
}

export const useAuthStore = defineStore('auth', () => {
  const accessToken = ref<string | null>(localStorage.getItem('access_token'))
  const refreshToken = ref<string | null>(localStorage.getItem('refresh_token'))
  const profile = ref<UserProfile | null>(null)
  const globalRole = ref<string | null>(null)
  const sites = ref<Record<string, string>>({})
  const permissions = ref<Record<string, boolean | string | string[]>>({})
  const clusterEnabled = ref(false)
  const hydrated = ref(false)

  const isLoggedIn = computed(() => !!accessToken.value)

  function parseJwt(token: string): any {
    try {
      return JSON.parse(atob(token.split('.')[1]))
    } catch {
      return null
    }
  }

  const username = computed(() => {
    if (profile.value?.username) return profile.value.username
    if (!accessToken.value) return ''
    const claims = parseJwt(accessToken.value)
    return claims?.username || ''
  })

  const role = computed(() => {
    if (globalRole.value) return globalRole.value
    if (profile.value?.role) return profile.value.role
    if (!accessToken.value) return ''
    const claims = parseJwt(accessToken.value)
    return claims?.role || ''
  })

  const authSource = computed(() => profile.value?.auth_source || 'local')

  function can(permission: string): boolean {
    if (!isLoggedIn.value) return false
    if (!hydrated.value) {
      // Before /api/auth/me resolves, rely on JWT role conservatively.
      return role.value === 'admin'
    }
    const val = permissions.value[permission]
    if (val === true || val === 'all') return true
    if (Array.isArray(val) && val.length > 0) return true
    return false
  }

  function defaultRoute(): string {
    if (can('system_read') || role.value === 'admin') return '/dashboard'
    if (can('site_read') || Object.keys(sites.value).length > 0) return '/hosts'
    if (can('site_events')) return '/security-events'
    return '/account'
  }

  async function fetchMe(force = false): Promise<void> {
    if (!accessToken.value) {
      hydrated.value = false
      return
    }
    if (hydrated.value && !force) return
    try {
      const resp = await authApi.me()
      const data = resp.data?.data
      if (data) {
        profile.value = data.user ?? null
        globalRole.value = data.global_role ?? data.user?.role ?? null
        sites.value = data.sites ?? {}
        permissions.value = data.permissions ?? {}
        clusterEnabled.value = data.cluster_enabled === true
        hydrated.value = true
      }
    } catch {
      // Keep JWT fallback; 401 interceptor handles expired sessions.
    }
  }

  function setTokens(access: string, refresh: string): void {
    accessToken.value = access
    refreshToken.value = refresh
    localStorage.setItem('access_token', access)
    localStorage.setItem('refresh_token', refresh)
  }

  async function login(user: string, pass: string, totpCode?: string): Promise<void> {
    const resp = await authApi.login(user, pass, totpCode)
    const data = resp.data.data
    setTokens(data.access_token, data.refresh_token)
    hydrated.value = false
    await fetchMe(true)
  }

  async function logout(): Promise<void> {
    if (refreshToken.value) {
      try {
        await authApi.logout(refreshToken.value)
      } catch (_) {}
    }
    accessToken.value = null
    refreshToken.value = null
    profile.value = null
    globalRole.value = null
    sites.value = {}
    permissions.value = {}
    clusterEnabled.value = false
    hydrated.value = false
    localStorage.removeItem('access_token')
    localStorage.removeItem('refresh_token')
  }

  return {
    accessToken,
    refreshToken,
    profile,
    globalRole,
    sites,
    permissions,
    clusterEnabled,
    hydrated,
    isLoggedIn,
    username,
    role,
    authSource,
    can,
    defaultRoute,
    fetchMe,
    setTokens,
    login,
    logout,
  }
})

import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { authApi } from '../api'

export const useAuthStore = defineStore('auth', () => {
  const accessToken = ref<string | null>(localStorage.getItem('access_token'))
  const refreshToken = ref<string | null>(localStorage.getItem('refresh_token'))

  const isLoggedIn = computed(() => !!accessToken.value)

  function parseJwt(token: string): any {
    try {
      return JSON.parse(atob(token.split('.')[1]))
    } catch {
      return null
    }
  }

  const username = computed(() => {
    if (!accessToken.value) return ''
    const claims = parseJwt(accessToken.value)
    return claims?.username || ''
  })

  const role = computed(() => {
    if (!accessToken.value) return ''
    const claims = parseJwt(accessToken.value)
    return claims?.role || ''
  })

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
  }

  async function logout(): Promise<void> {
    if (refreshToken.value) {
      try {
        await authApi.logout(refreshToken.value)
      } catch (_) {}
    }
    accessToken.value = null
    refreshToken.value = null
    localStorage.removeItem('access_token')
    localStorage.removeItem('refresh_token')
  }

  return { accessToken, refreshToken, isLoggedIn, username, role, setTokens, login, logout }
})

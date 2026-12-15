import { oidcApi } from './api'

/** Where a failed single sign-on leaves its message for the login page. */
export const OIDC_ERROR_KEY = 'oidc_error'

/**
 * The identity provider sends the browser back to `/ui/oidc/callback?code&state`.
 * The admin UI routes by hash, so that path is not a route: it is handled here,
 * before the app mounts. The code and state are posted to the API, which checks
 * the state, redeems the code with the PKCE verifier and verifies the ID token;
 * the session it answers with is stored like a password sign-in. The query is
 * dropped from the address bar either way, so the one-time code is not kept in
 * the history.
 */
export async function completeOidcCallback(): Promise<void> {
  if (!window.location.pathname.endsWith('/oidc/callback')) return
  const params = new URLSearchParams(window.location.search)
  const code = params.get('code')
  const state = params.get('state')
  const providerError = params.get('error')
  const base = window.location.pathname.replace(/oidc\/callback$/, '')
  try {
    if (providerError || !code || !state) {
      throw new Error(providerError || 'missing code or state')
    }
    const resp = await oidcApi.callback(code, state)
    const session = resp.data.data
    localStorage.setItem('access_token', session.access_token)
    localStorage.setItem('refresh_token', session.refresh_token)
    sessionStorage.removeItem(OIDC_ERROR_KEY)
    window.history.replaceState(null, '', `${base}#/dashboard`)
  } catch (e: any) {
    sessionStorage.setItem(OIDC_ERROR_KEY, e?.response?.data?.error || e?.message || 'sign-in failed')
    window.history.replaceState(null, '', `${base}#/login`)
  }
}

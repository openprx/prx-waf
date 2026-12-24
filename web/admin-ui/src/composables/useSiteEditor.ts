import { ref, type Ref } from 'vue'

export interface ChangeReceiptSummary {
  operation_id?: string
  status?: string
  saved?: boolean
  persisted?: boolean
  delivered?: boolean
  applied?: boolean
  served?: boolean
  shadowed?: boolean
  reason?: string | null
  target_version?: number | null
}

/**
 * Shared site-scoped editor state with concurrency protection:
 * - Cancels in-flight GETs on site switch via AbortController
 * - Drops out-of-order responses via monotonic requestSeq
 * - Tracks dirty state and blocks submission whenever the latest load failed
 * - Surfaces 409 optimistic version conflicts and unified ChangeReceipt status
 */
export function useSiteEditor<T>(initialDraft: () => T) {
  const siteCode = ref<string>('')
  const draft = ref<T>(initialDraft()) as Ref<T>
  const version = ref<number | null>(null)
  const loading = ref(false)
  const saving = ref(false)
  const isDirty = ref(false)
  const loadError = ref('')
  const saveError = ref('')
  const conflictDetail = ref<string>('')
  const receipt = ref<ChangeReceiptSummary | null>(null)

  let requestSeq = 0
  let abortCtrl: AbortController | null = null

  function markDirty() {
    isDirty.value = true
  }

  function resetDraft() {
    draft.value = initialDraft()
    version.value = null
    isDirty.value = false
    loadError.value = ''
    saveError.value = ''
    conflictDetail.value = ''
    receipt.value = null
  }

  async function selectSite(
    nextSite: string,
    loader: (code: string, signal: AbortSignal) => Promise<{ data: T; version?: number | null }>,
    options?: { force?: boolean },
  ): Promise<boolean> {
    if (!options?.force && isDirty.value && siteCode.value && siteCode.value !== nextSite) {
      if (typeof window !== 'undefined' && typeof window.confirm === 'function') {
        const proceed = window.confirm('Discard unsaved changes for the current site?')
        if (!proceed) return false
      }
    }

    abortCtrl?.abort()
    abortCtrl = new AbortController()
    const seq = ++requestSeq

    siteCode.value = nextSite
    draft.value = initialDraft()
    version.value = null
    isDirty.value = false
    loadError.value = ''
    saveError.value = ''
    conflictDetail.value = ''
    receipt.value = null

    if (!nextSite) {
      loading.value = false
      return true
    }

    loading.value = true
    try {
      const result = await loader(nextSite, abortCtrl.signal)
      if (seq !== requestSeq) {
        return false
      }
      draft.value = result.data
      version.value = result.version ?? null
      isDirty.value = false
      return true
    } catch (err: any) {
      if (seq !== requestSeq || err?.code === 'ERR_CANCELED' || err?.name === 'AbortError') {
        return false
      }
      draft.value = initialDraft()
      version.value = null
      loadError.value = err?.response?.data?.error || err?.message || 'Failed to load site configuration'
      return false
    } finally {
      if (seq === requestSeq) {
        loading.value = false
      }
    }
  }

  async function submit(
    saver: (code: string, payload: T, expectedVersion: number | null) => Promise<any>,
  ): Promise<boolean> {
    if (!siteCode.value) {
      saveError.value = 'No site selected'
      return false
    }
    if (loading.value || loadError.value) {
      saveError.value = 'Cannot save while site configuration failed to load; reload first'
      return false
    }
    saving.value = true
    saveError.value = ''
    conflictDetail.value = ''
    const submittedSite = siteCode.value
    const submittedSeq = requestSeq
    try {
      const resp = await saver(submittedSite, draft.value, version.value)
      if (submittedSeq !== requestSeq || submittedSite !== siteCode.value) {
        return false
      }
      const data = resp?.data?.data ?? resp?.data ?? {}
      const opReceipt =
        resp?.data?.receipt ??
        resp?.data?.operation ??
        data?.receipt ??
        data?.operation ??
        null
      if (typeof data?.version === 'number') {
        version.value = data.version
      } else if (typeof opReceipt?.target_version === 'number') {
        version.value = opReceipt.target_version
      }
      if (opReceipt) {
        receipt.value = opReceipt
      } else if (data?.runtime && typeof data.runtime.applied === 'boolean') {
        receipt.value = {
          status: data.runtime.applied ? 'applied' : 'shadowed',
          saved: true,
          persisted: true,
          applied: data.runtime.applied,
          served: data.runtime.applied,
          shadowed: !data.runtime.applied,
          reason: data.runtime.reason ?? null,
        }
      } else {
        // Never fabricate `applied=true` when the server returned neither a
        // ChangeReceipt nor an explicit runtime execution verdict.
        receipt.value = {
          status: 'pending_confirmation',
          saved: true,
          persisted: true,
          applied: false,
          served: false,
          shadowed: false,
          reason: 'Saved to database; awaiting explicit runtime execution receipt.',
        }
      }
      isDirty.value = false
      return true
    } catch (err: any) {
      if (submittedSeq !== requestSeq) {
        return false
      }
      if (err?.response?.status === 409) {
        conflictDetail.value =
          err?.response?.data?.error ||
          'Version conflict: another user updated this site. Reload to inspect the latest version.'
      }
      saveError.value = err?.response?.data?.error || err?.message || 'Save failed'
      return false
    } finally {
      if (submittedSeq === requestSeq) {
        saving.value = false
      }
    }
  }

  function dispose() {
    abortCtrl?.abort()
    abortCtrl = null
  }

  return {
    siteCode,
    draft,
    version,
    loading,
    saving,
    isDirty,
    loadError,
    saveError,
    conflictDetail,
    receipt,
    markDirty,
    resetDraft,
    selectSite,
    submit,
    dispose,
  }
}

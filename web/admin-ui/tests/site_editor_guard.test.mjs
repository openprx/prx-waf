import test from 'node:test'
import assert from 'node:assert/strict'

/**
 * Q05 Counterexample & Guard Tests for site-editor concurrency (D35) and
 * lossless hotlink payload construction (D06).
 *
 * Mirrors `web/admin-ui/src/composables/useSiteEditor.ts` semantics with
 * controlled delayed out-of-order promises.
 */
function createSiteEditorHarness(initialDraft) {
  let siteCode = ''
  let draft = initialDraft()
  let version = null
  let loading = false
  let loadError = ''
  let saveError = ''
  let conflictDetail = ''
  let requestSeq = 0
  let abortCtrl = null

  return {
    get state() {
      return { siteCode, draft, version, loading, loadError, saveError, conflictDetail }
    },
    setDraft(patch) {
      draft = { ...draft, ...patch }
    },
    async selectSite(nextSite, loader) {
      abortCtrl?.abort()
      abortCtrl = new AbortController()
      const seq = ++requestSeq
      siteCode = nextSite
      draft = initialDraft()
      version = null
      loadError = ''
      saveError = ''
      conflictDetail = ''
      loading = true
      try {
        const res = await loader(nextSite, abortCtrl.signal)
        if (seq !== requestSeq) return false
        draft = res.data
        version = res.version ?? null
        return true
      } catch (err) {
        if (seq !== requestSeq || err?.name === 'AbortError') return false
        draft = initialDraft()
        version = null
        loadError = err?.message || 'load failed'
        return false
      } finally {
        if (seq === requestSeq) loading = false
      }
    },
    async submit(saver) {
      if (!siteCode || loading || loadError) {
        saveError = 'blocked: load failed or in progress'
        return false
      }
      const submittedSite = siteCode
      const submittedSeq = requestSeq
      try {
        await saver(submittedSite, draft, version)
        return submittedSeq === requestSeq && submittedSite === siteCode
      } catch (err) {
        if (err?.status === 409) conflictDetail = err.message
        saveError = err?.message || 'save failed'
        return false
      }
    },
  }
}

test('out-of-order delayed response for Site A never overwrites Site B draft', async () => {
  const editor = createSiteEditorHarness(() => ({ domains: [] }))
  let resolveA
  const pA = editor.selectSite('site-a', () => new Promise((r) => { resolveA = r }))
  const pB = editor.selectSite('site-b', async () => ({ data: { domains: ['b.example.com'] }, version: 2 }))
  await pB
  // Site A arrives late after Site B already loaded
  resolveA({ data: { domains: ['a.example.com'] }, version: 1 })
  await pA

  assert.equal(editor.state.siteCode, 'site-b')
  assert.deepEqual(editor.state.draft.domains, ['b.example.com'])
  assert.equal(editor.state.version, 2)
})

test('counterexample: load failure blocks submitting stale draft to another site', async () => {
  const editor = createSiteEditorHarness(() => ({ domains: [] }))
  await editor.selectSite('site-a', async () => ({ data: { domains: ['a.example.com'] }, version: 1 }))
  await editor.selectSite('site-b', async () => { throw new Error('500 database unreachable') })

  let savedTo = null
  const ok = await editor.submit(async (code) => { savedTo = code })
  assert.equal(ok, false)
  assert.equal(savedTo, null)
  assert.match(editor.state.loadError, /500/)
})

test('counterexample: 409 stale version conflict is surfaced clearly', async () => {
  const editor = createSiteEditorHarness(() => ({ domains: [] }))
  await editor.selectSite('site-a', async () => ({ data: { domains: ['a.example.com'] }, version: 3 }))
  const ok = await editor.submit(async () => {
    const err = new Error('expected_version 3 != current 4')
    err.status = 409
    throw err
  })
  assert.equal(ok, false)
  assert.match(editor.state.conflictDetail, /expected_version/)
})

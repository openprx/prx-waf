#!/usr/bin/env node
/**
 * Q05: Real browser E2E runner (Playwright — Desktop 1440x900 & Mobile 390x844).
 *
 * Refuses to fake browser verification via HTTP clients: if Playwright or a
 * Chromium binary is absent, exits with explicit `NOT_EXECUTED` JSON report.
 */
import fs from 'node:fs'

const baseUrl = process.env.PRX_UI_URL || 'http://127.0.0.1:9090/ui/'
const username = process.env.PRX_ADMIN_USER || 'admin'
const password = process.env.PRX_ADMIN_PASSWORD || ''
const reportPath = process.env.PRX_Q05_REPORT || ''

function emit(report, code) {
  const text = JSON.stringify(report, null, 2)
  if (reportPath) fs.writeFileSync(reportPath, text + '\n', 'utf8')
  else console.log(text)
  process.exit(code)
}

async function run() {
  let playwright
  try {
    playwright = await import('playwright')
  } catch {
    emit({
      suite: 'Q05-browser-e2e',
      status: 'NOT_EXECUTED',
      reason: 'playwright package not installed in this environment',
      base_url: baseUrl,
    }, 2)
  }

  if (!password) {
    emit({
      suite: 'Q05-browser-e2e',
      status: 'NOT_EXECUTED',
      reason: 'PRX_ADMIN_PASSWORD not provided',
      base_url: baseUrl,
    }, 2)
  }

  const results = []
  const viewports = [
    { name: 'desktop', width: 1440, height: 900 },
    { name: 'mobile', width: 390, height: 844 },
  ]
  const browser = await playwright.chromium.launch({ headless: true })
  try {
    for (const vp of viewports) {
      const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height } })
      const page = await ctx.newPage()
      await page.goto(baseUrl, { waitUntil: 'networkidle' })
      // Login flow
      await page.fill('input[type="text"], input[name="username"]', username)
      await page.fill('input[type="password"]', password)
      await page.click('button[type="submit"]')
      await page.waitForURL(/#\/(dashboard|hosts|account)/, { timeout: 10000 })

      // Language switch does not drop route
      const localeSelect = page.locator('aside select').first()
      if (await localeSelect.count()) {
        await localeSelect.selectOption('zh')
        await localeSelect.selectOption('en')
      }

      // Verify new management pages mount cleanly without JS uncaught errors
      const pageErrors = []
      page.on('pageerror', (err) => pageErrors.push(String(err)))
      for (const route of ['#/account', '#/cc-protection', '#/challenge', '#/rule-packs', '#/plugins', '#/tunnels', '#/tenants', '#/cluster/quotas', '#/operations']) {
        await page.goto(`${baseUrl}${route}`, { waitUntil: 'domcontentloaded' })
        await page.waitForTimeout(200)
      }
      results.push({
        viewport: vp.name,
        status: pageErrors.length === 0 ? 'PASS' : 'FAILED',
        page_errors: pageErrors,
      })
      await ctx.close()
    }
  } finally {
    await browser.close()
  }

  const failed = results.some((r) => r.status !== 'PASS')
  emit({
    suite: 'Q05-browser-e2e',
    status: failed ? 'FAILED' : 'PASS',
    base_url: baseUrl,
    viewports: results,
  }, failed ? 1 : 0)
}

run().catch((err) => {
  emit({ suite: 'Q05-browser-e2e', status: 'FAILED', error: String(err) }, 1)
})

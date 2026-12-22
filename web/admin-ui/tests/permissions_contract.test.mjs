import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(__dirname, '../../..')
const uiSrc = path.resolve(__dirname, '../src')

function pascalToSnake(name) {
  return name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase()
}

function loadBackendPermissions() {
  const authzPath = path.join(repoRoot, 'crates/waf-api/src/authz.rs')
  const src = fs.readFileSync(authzPath, 'utf8')
  const match = src.match(/impl Permission\s*\{[\s\S]*?pub const ALL:\s*\[Self;\s*\d+\]\s*=\s*\[([\s\S]*?)\];/)
  assert.ok(match, 'Permission::ALL block not found in authz.rs')
  const perms = new Set()
  for (const m of match[1].matchAll(/Self::([A-Za-z0-9]+)/g)) {
    const snake = pascalToSnake(m[1])
    if (snake !== 'public') perms.add(snake)
  }
  assert.ok(perms.size >= 15, `expected >=15 backend permissions, got ${perms.size}`)
  return perms
}

function walkFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) walkFiles(full, out)
    else if (/\.(ts|vue)$/.test(entry.name)) out.push(full)
  }
  return out
}

test('every UI permission key in router, Layout, stores, and views matches backend Permission::ALL', () => {
  const backendPerms = loadBackendPermissions()
  const files = walkFiles(uiSrc)
  const unknown = []
  let checked = 0

  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8')
    const rel = path.relative(uiSrc, file)
    for (const m of content.matchAll(/(?:\bcan\(|permission:\s*)(['"])([^'"]+)\1/g)) {
      const key = m[2]
      checked += 1
      if (!backendPerms.has(key)) {
        unknown.push(`${rel}: '${key}'`)
      }
    }
  }

  assert.ok(checked >= 50, `expected >=50 permission references across UI, found ${checked}`)
  assert.deepEqual(
    unknown,
    [],
    `UI references unknown permission keys not returned by GET /api/auth/me: ${unknown.join(', ')}`,
  )
})

<template>
  <Layout>
    <div class="p-6">
      <div class="flex items-center justify-between mb-6">
        <h2 class="text-xl font-semibold text-gray-800">{{ $t('nav.customRules') }}</h2>
        <button v-if="!editor" @click="openNew" class="btn-primary">+ {{ $t('rules.newRule') }}</button>
      </div>

      <div v-if="notice" role="status" class="mb-4 text-sm text-green-700 bg-green-50 rounded p-3">{{ notice }}</div>
      <div v-if="listError" role="alert" class="mb-4 text-sm text-red-600 bg-red-50 rounded p-3">{{ listError }}</div>

      <!-- Editor -->
      <div v-if="editor" class="bg-white rounded-xl shadow-sm p-4 mb-6 space-y-4">
        <div class="flex items-center justify-between">
          <h3 class="text-sm font-semibold">
            {{ editor.id ? $t('customRules.editRule') : $t('rules.createRule') }}
            <span v-if="editor.id" class="ms-2 text-xs font-normal text-gray-500">
              {{ $t('customRules.version') }} {{ editor.version }}
            </span>
          </h3>
        </div>

        <div v-if="formError" role="alert" class="text-sm text-red-600 bg-red-50 rounded p-3">
          <p class="font-medium">{{ $t('customRules.notSaved') }}</p>
          <p class="font-mono text-xs mt-1 break-words">{{ formError }}</p>
        </div>
        <div v-if="conflict" role="alert" class="text-sm text-amber-800 bg-amber-50 rounded p-3 space-y-2">
          <p>{{ $t('customRules.conflict') }}</p>
          <p class="font-mono text-xs break-words">{{ conflict }}</p>
          <button type="button" @click="reloadEditor" class="btn-secondary text-sm">{{ $t('customRules.reload') }}</button>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
          <label class="text-sm">
            <span class="block text-gray-600 mb-1">{{ $t('common.name') }}</span>
            <input v-model="editor.form.name" type="text" required class="input" />
          </label>
          <!-- The hints sit outside the labels, so a field's name is only its label. -->
          <div class="text-sm">
            <label for="cr-host" class="block text-gray-600 mb-1">{{ $t('rules.host') }}</label>
            <input id="cr-host" v-model="editor.form.host_code" type="text" class="input font-mono" :placeholder="'*'" aria-describedby="cr-host-hint" />
            <span id="cr-host-hint" class="block text-xs text-gray-400 mt-1">{{ $t('customRules.hostHint') }}</span>
          </div>
          <div class="text-sm">
            <label for="cr-priority" class="block text-gray-600 mb-1">{{ $t('rules.priority') }}</label>
            <input id="cr-priority" v-model.number="editor.form.priority" type="number" class="input" aria-describedby="cr-priority-hint" />
            <span id="cr-priority-hint" class="block text-xs text-gray-400 mt-1">{{ $t('customRules.priorityHint') }}</span>
          </div>
          <label class="text-sm md:col-span-3">
            <span class="block text-gray-600 mb-1">{{ $t('customRules.description') }}</span>
            <input v-model="editor.form.description" type="text" class="input" />
          </label>
          <label class="text-sm">
            <span class="block text-gray-600 mb-1">{{ $t('security.action') }}</span>
            <select v-model="editor.form.action" class="input">
              <option value="block">{{ $t('customRules.actionBlock') }}</option>
              <option value="allow">{{ $t('customRules.actionAllow') }}</option>
              <option value="log">{{ $t('customRules.actionLog') }}</option>
              <option value="challenge">{{ $t('customRules.actionChallenge') }}</option>
              <option
                v-if="!['block', 'allow', 'log', 'challenge'].includes(editor.form.action)"
                :value="editor.form.action"
              >{{ editor.form.action }}</option>
            </select>
          </label>
          <label class="text-sm">
            <span class="block text-gray-600 mb-1">{{ $t('customRules.actionStatus') }}</span>
            <input v-model.number="editor.form.action_status" type="number" min="100" max="599" class="input" />
          </label>
          <label class="text-sm">
            <span class="block text-gray-600 mb-1">{{ $t('customRules.actionMsg') }}</span>
            <input v-model="editor.form.action_msg" type="text" class="input" />
          </label>
          <label class="text-sm flex items-center gap-2">
            <input type="checkbox" v-model="editor.form.enabled" />
            {{ $t('common.enabled') }}
          </label>
        </div>
        <p v-if="editor.form.action === 'challenge'" class="text-xs text-blue-800 bg-blue-50 rounded p-2">
          {{ $t('customRules.challengeNote') }}
        </p>
        <p v-if="editor.form.action === 'allow'" class="text-xs text-gray-600 bg-gray-50 rounded p-2">
          {{ $t('customRules.allowNote') }}
        </p>

        <!-- Match mode -->
        <div class="flex flex-wrap gap-4 text-sm">
          <label class="flex items-center gap-1">
            <input type="radio" value="conditions" v-model="editor.mode" /> {{ $t('customRules.modeConditions') }}
          </label>
          <label class="flex items-center gap-1">
            <input type="radio" value="script" v-model="editor.mode" /> {{ $t('customRules.modeScript') }}
          </label>
        </div>

        <!-- Conditions -->
        <div v-if="editor.mode === 'conditions'" class="space-y-2">
          <div v-if="editor.rows !== null" class="space-y-2">
            <div class="flex items-center gap-3 text-sm">
              <span class="text-gray-600">{{ $t('customRules.matchMode') }}</span>
              <select v-model="editor.form.condition_op" class="input w-auto">
                <option value="and">{{ $t('customRules.matchAll') }}</option>
                <option value="or">{{ $t('customRules.matchAny') }}</option>
                <option
                  v-if="!['and', 'or'].includes(editor.form.condition_op)"
                  :value="editor.form.condition_op"
                >{{ editor.form.condition_op }}</option>
              </select>
            </div>
            <div
              v-for="(row, i) in editor.rows"
              :key="i"
              :class="['grid grid-cols-1 md:grid-cols-12 gap-2 items-start rounded p-2', errorRow === i ? 'bg-red-50 ring-1 ring-red-300' : 'bg-gray-50']"
            >
              <select v-model="row.field" class="input md:col-span-2" :aria-label="$t('rules.field')">
                <option v-for="f in CONDITION_FIELDS" :key="f" :value="f">{{ f }}</option>
              </select>
              <input
                v-if="row.field === 'header'"
                v-model="row.header"
                type="text"
                class="input md:col-span-2 font-mono"
                :placeholder="$t('customRules.headerName')"
                :aria-label="$t('customRules.headerName')"
              />
              <select
                v-model="row.operator"
                :class="['input', row.field === 'header' ? 'md:col-span-2' : 'md:col-span-3']"
                :aria-label="$t('rules.operator')"
              >
                <option v-for="op in CONDITION_OPERATORS" :key="op" :value="op">{{ op }}</option>
              </select>
              <div :class="row.field === 'header' ? 'md:col-span-5' : 'md:col-span-6'">
                <textarea
                  v-if="valueKind(row.operator) === 'list'"
                  v-model="row.value"
                  rows="3"
                  class="input font-mono"
                  :aria-label="$t('rules.value')"
                />
                <input
                  v-else
                  v-model="row.value"
                  type="text"
                  :inputmode="valueKind(row.operator) === 'number' ? 'numeric' : undefined"
                  class="input font-mono"
                  :placeholder="$t('rules.value')"
                  :aria-label="$t('rules.value')"
                  :aria-invalid="errorRow === i ? 'true' : undefined"
                />
                <span v-if="valueKind(row.operator) === 'list'" class="block text-xs text-gray-400 mt-1">{{ $t('customRules.listHint') }}</span>
                <span v-else-if="valueKind(row.operator) === 'number'" class="block text-xs text-gray-400 mt-1">{{ $t('customRules.numberHint') }}</span>
                <span v-else-if="row.operator === 'cidr_match'" class="block text-xs text-gray-400 mt-1">{{ $t('customRules.cidrHint') }}</span>
              </div>
              <button
                type="button"
                @click="editor.rows.splice(i, 1)"
                class="text-red-500 hover:text-red-700 text-xs md:col-span-1 py-2"
              >{{ $t('customRules.removeCondition') }}</button>
            </div>
            <button type="button" @click="addRow" class="btn-secondary text-sm">+ {{ $t('customRules.addCondition') }}</button>
          </div>
          <div v-else class="space-y-1">
            <p class="text-xs text-amber-700 bg-amber-50 rounded p-2">{{ $t('customRules.jsonModeNote') }}</p>
            <textarea v-model="editor.conditionsJson" rows="8" class="input font-mono" :aria-label="$t('customRules.conditionsJson')" />
          </div>
        </div>

        <!-- Script -->
        <div v-else class="space-y-1">
          <label class="block text-sm font-medium text-gray-700">{{ $t('rules.script') }}</label>
          <textarea
            v-model="editor.form.script"
            placeholder='path.starts_with("/admin") && method == "POST"'
            class="w-full border border-gray-300 rounded-lg px-3 py-2 text-sm font-mono h-32 focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
          <p class="text-xs text-gray-500">{{ $t('customRules.scriptHint') }}</p>
          <p v-if="hasStoredConditions" class="text-xs text-amber-700 bg-amber-50 rounded p-2">
            {{ $t('customRules.scriptIgnoresConditions') }}
          </p>
        </div>

        <div class="flex gap-2">
          <button type="button" @click="save" :disabled="busy" class="btn-primary text-sm">
            {{ editor.id ? $t('customRules.saveChanges') : $t('common.create') }}
          </button>
          <button type="button" @click="closeEditor" :disabled="busy" class="btn-secondary text-sm">{{ $t('common.cancel') }}</button>
        </div>

        <!-- Dry run -->
        <div class="border-t pt-4 space-y-3">
          <h4 class="text-sm font-semibold text-gray-700">{{ $t('customRules.testTitle') }}</h4>
          <p class="text-xs text-gray-500">{{ $t('customRules.testIntro') }}</p>
          <div class="grid grid-cols-1 md:grid-cols-6 gap-2">
            <select v-model="sample.method" class="input" :aria-label="$t('customRules.method')">
              <option v-for="m in ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']" :key="m" :value="m">{{ m }}</option>
            </select>
            <input v-model="sample.path" class="input md:col-span-3 font-mono" :placeholder="'/path'" :aria-label="$t('customRules.path')" />
            <input v-model="sample.client_ip" class="input md:col-span-2 font-mono" :placeholder="$t('customRules.clientIp')" :aria-label="$t('customRules.clientIp')" />
            <input v-model="sample.query" class="input md:col-span-6 font-mono" :placeholder="$t('customRules.query')" :aria-label="$t('customRules.query')" />
            <textarea v-model="sample.headers" rows="3" class="input md:col-span-3 font-mono" :placeholder="$t('customRules.headersHint')" :aria-label="$t('customRules.headers')" />
            <textarea v-model="sample.body" rows="3" class="input md:col-span-3 font-mono" :placeholder="$t('customRules.body')" :aria-label="$t('customRules.body')" />
          </div>
          <button type="button" @click="runTest" :disabled="busy" class="btn-secondary text-sm">{{ $t('customRules.runTest') }}</button>
          <div v-if="testError" role="alert" class="text-sm text-red-600 bg-red-50 rounded p-3 font-mono text-xs break-words">{{ testError }}</div>
          <div v-if="testResult" role="status" :class="['text-sm rounded p-3', testResult.matched ? 'bg-red-50 text-red-800' : 'bg-gray-50 text-gray-700']">
            <p class="font-medium">
              {{ testResult.matched ? $t('customRules.resultMatched', { action: testResult.action }) : $t('customRules.resultNotMatched') }}
            </p>
            <p class="text-xs mt-1">
              {{ $t('customRules.outcome') }}: {{ $t('customRules.outcomes.' + testResult.outcome) }}
              · {{ testResult.evaluated === 'script' ? $t('customRules.evaluatedScript') : $t('customRules.evaluatedConditions') }}
            </p>
            <p v-if="testResult.detail" class="text-xs font-mono mt-1 break-words">{{ testResult.detail }}</p>
          </div>
        </div>
      </div>

      <!-- Rules list -->
      <div class="bg-white rounded-xl shadow-sm overflow-hidden">
        <table class="w-full text-sm">
          <thead class="bg-gray-50 border-b">
            <tr>
              <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('common.name') }}</th>
              <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('rules.host') }}</th>
              <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('rules.priority') }}</th>
              <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('security.action') }}</th>
              <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('common.enabled') }}</th>
              <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('customRules.version') }}</th>
              <th class="text-start px-4 py-3 font-medium text-gray-600">{{ $t('customRules.runtime') }}</th>
              <th class="px-4 py-3"></th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100">
            <tr v-for="r in rules" :key="r.id" class="hover:bg-gray-50 align-top">
              <td class="px-4 py-3 font-medium">{{ r.name }}</td>
              <td class="px-4 py-3 font-mono text-gray-500">{{ r.host_code }}</td>
              <td class="px-4 py-3">{{ r.priority }}</td>
              <td class="px-4 py-3">
                <span :class="r.action === 'block' || r.action === 'challenge' ? 'bg-red-100 text-red-700' : 'bg-blue-100 text-blue-700'"
                      class="text-xs px-2 py-0.5 rounded font-medium">{{ r.action }}</span>
                <span v-if="r.action === 'challenge'" class="block text-xs text-gray-500 mt-1">{{ $t('customRules.challengeShort') }}</span>
              </td>
              <td class="px-4 py-3"><Badge :active="r.enabled" :yes="$t('common.yes')" :no="$t('common.no')" /></td>
              <td class="px-4 py-3">{{ r.version }}</td>
              <td class="px-4 py-3 max-w-xs">
                <span v-if="r.runtime?.applied" class="text-xs text-green-700">{{ $t('customRules.applied') }}</span>
                <template v-else>
                  <span class="text-xs text-red-700">{{ $t('customRules.notApplied') }}</span>
                  <span v-if="r.runtime?.reason" class="block text-xs text-gray-500 break-words">{{ r.runtime.reason }}</span>
                </template>
              </td>
              <td class="px-4 py-3 text-end whitespace-nowrap">
                <button @click="openEdit(r)" class="text-blue-600 hover:text-blue-800 text-xs me-3">{{ $t('common.edit') }}</button>
                <button @click="deleteRule(r.id)" class="text-red-500 hover:text-red-700 text-xs">{{ $t('common.delete') }}</button>
              </td>
            </tr>
            <tr v-if="!rules.length">
              <td colspan="8" class="px-4 py-6 text-center text-gray-400">{{ $t('rules.noCustomRules') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </Layout>
</template>

<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { customRulesApi } from '../api'
import {
  CONDITION_FIELDS,
  CONDITION_OPERATORS,
  type ConditionRow,
  type RuleDefinition,
  DEFINITION_KEYS,
  conditionIndexOf,
  conditionsOfRows,
  definitionOf,
  firstBlankValueRow,
  headersFromText,
  rowsFromConditions,
  sameJson,
  valueKind,
} from '../api/customRules'
import Layout from '../components/Layout.vue'
import Badge from '../components/Badge.vue'

const { t } = useI18n()

/** What the inputs hold; text inputs only, converted on save. */
interface FormFields {
  host_code: string
  name: string
  description: string
  priority: number
  enabled: boolean
  condition_op: string
  action: string
  action_status: number
  action_msg: string
  script: string
}

interface Editor {
  id: string | null
  version: number
  /** The stored definition (edit) or the defaults (create). */
  original: RuleDefinition
  form: FormFields
  /** The form as it was opened, to tell which fields the user changed. */
  initial: FormFields
  mode: 'conditions' | 'script'
  initialMode: 'conditions' | 'script'
  /** Condition rows; `null` when the stored conditions are edited as JSON. */
  rows: ConditionRow[] | null
  initialRows: ConditionRow[] | null
  conditionsJson: string
  initialConditionsJson: string
}

const rules = ref<any[]>([])
const editor = ref<Editor | null>(null)
const busy = ref(false)
const notice = ref('')
const listError = ref('')
const formError = ref('')
const conflict = ref('')
const errorRow = ref<number | null>(null)
const testError = ref('')
const testResult = ref<any>(null)
const sample = ref({ method: 'GET', path: '/', query: '', headers: '', body: '', client_ip: '' })

const NEW_RULE: RuleDefinition = {
  host_code: '*',
  name: '',
  description: null,
  priority: 100,
  enabled: true,
  condition_op: 'and',
  conditions: [],
  action: 'block',
  action_status: 403,
  action_msg: null,
  script: null,
}

const hasStoredConditions = computed(() => {
  const e = editor.value
  if (!e) return false
  if (e.rows !== null) return e.rows.length > 0
  return e.conditionsJson.trim() !== '' && e.conditionsJson.trim() !== '[]' && e.conditionsJson.trim() !== 'null'
})

function apiError(err: any): string {
  return err?.response?.data?.error || err?.message || t('customRules.requestFailed')
}

async function load() {
  listError.value = ''
  try {
    const r = await customRulesApi.list()
    rules.value = r.data.data
  } catch (err) {
    listError.value = apiError(err)
  }
}

function formOf(def: RuleDefinition): FormFields {
  return {
    host_code: def.host_code,
    name: def.name,
    description: def.description ?? '',
    priority: def.priority,
    enabled: def.enabled,
    condition_op: def.condition_op,
    action: def.action,
    action_status: def.action_status,
    action_msg: def.action_msg ?? '',
    script: def.script ?? '',
  }
}

function open(id: string | null, version: number, original: RuleDefinition) {
  const rows = rowsFromConditions(original.conditions)
  const json = JSON.stringify(original.conditions ?? [], null, 2)
  const mode = (original.script ?? '').trim() !== '' ? 'script' : 'conditions'
  editor.value = {
    id,
    version,
    original,
    form: formOf(original),
    initial: formOf(original),
    mode,
    initialMode: mode,
    rows: rows ? rows.map((r) => ({ ...r })) : null,
    initialRows: rows,
    conditionsJson: json,
    initialConditionsJson: json,
  }
  formError.value = ''
  conflict.value = ''
  errorRow.value = null
  testError.value = ''
  testResult.value = null
}

function openNew() {
  notice.value = ''
  open(null, 0, { ...NEW_RULE, conditions: [] })
  editor.value?.rows?.push({ field: 'path', header: '', operator: 'starts_with', value: '' })
  if (editor.value) editor.value.initialRows = []
}

function openEdit(row: any) {
  notice.value = ''
  open(row.id, row.version, definitionOf(row))
}

function closeEditor() {
  editor.value = null
}

function addRow() {
  editor.value?.rows?.push({ field: 'path', header: '', operator: 'eq', value: '' })
}

/** A text field as stored: the original value while untouched, else blank → null. */
function nullable(e: Editor, key: 'description' | 'action_msg'): string | null {
  if (e.form[key] === e.initial[key]) return e.original[key]
  return e.form[key].trim() === '' ? null : e.form[key]
}

/**
 * The definition to send. Every field the user did not touch is the stored
 * value itself, so opening a rule and saving it sends back what was loaded.
 */
function definition(e: Editor): RuleDefinition {
  const out = { ...e.original }
  for (const key of ['host_code', 'name', 'priority', 'enabled', 'condition_op', 'action', 'action_status'] as const) {
    if (e.form[key] !== e.initial[key]) (out as any)[key] = e.form[key]
  }
  out.description = nullable(e, 'description')
  out.action_msg = nullable(e, 'action_msg')
  const modeChanged = e.mode !== e.initialMode
  if (e.mode === 'conditions') {
    if (e.rows !== null) {
      if (modeChanged || !sameJson(e.rows, e.initialRows)) out.conditions = conditionsOfRows(e.rows)
    } else if (e.conditionsJson !== e.initialConditionsJson) {
      out.conditions = JSON.parse(e.conditionsJson)
    }
    // Leaving script mode removes the script.
    if (modeChanged) out.script = null
  } else if (modeChanged || e.form.script !== e.initial.script) {
    out.script = e.form.script
  }
  return out
}

function sameDefinition(a: RuleDefinition, b: RuleDefinition): boolean {
  return DEFINITION_KEYS.every((k) => sameJson(a[k], b[k]))
}

function showWriteError(err: any) {
  const status = err?.response?.status
  const message = apiError(err)
  if (status === 409) {
    conflict.value = message
    return
  }
  formError.value = message
  errorRow.value = conditionIndexOf(message)
}

async function save() {
  const e = editor.value
  if (!e) return
  formError.value = ''
  conflict.value = ''
  errorRow.value = null
  let def: RuleDefinition
  try {
    def = definition(e)
  } catch {
    formError.value = t('customRules.invalidJson')
    return
  }
  if (e.id && sameDefinition(def, e.original)) {
    notice.value = t('customRules.noChanges')
    editor.value = null
    return
  }
  if (def.name.trim() === '') {
    formError.value = t('customRules.nameRequired')
    return
  }
  // Only rows that are sent: `definition` puts new conditions in `def` when
  // the rows changed, and keeps the stored ones (the same object) otherwise.
  if (e.mode === 'conditions' && e.rows !== null && def.conditions !== e.original.conditions) {
    const blank = firstBlankValueRow(e.rows)
    if (blank !== null) {
      formError.value = t('customRules.blankValue', { n: blank + 1 })
      errorRow.value = blank
      return
    }
  }
  busy.value = true
  try {
    const r = e.id ? await customRulesApi.update(e.id, def, e.version) : await customRulesApi.create(def)
    const data = r.data.data
    const runtime = data?.runtime
    if (r.data.changed === false) {
      notice.value = t('customRules.noChanges')
    } else if (runtime?.applied) {
      notice.value = t('customRules.savedApplied', { version: data.version })
    } else {
      notice.value = t('customRules.savedNotApplied', { version: data.version, reason: runtime?.reason ?? '' })
    }
    editor.value = null
    await load()
  } catch (err) {
    showWriteError(err)
  } finally {
    busy.value = false
  }
}

/** Re-open the editor on the rule as it is stored now; local edits are dropped. */
async function reloadEditor() {
  const e = editor.value
  if (!e?.id) return
  await load()
  const fresh = rules.value.find((r) => r.id === e.id)
  if (fresh) {
    openEdit(fresh)
  } else {
    editor.value = null
    listError.value = t('customRules.ruleGone')
  }
}

async function runTest() {
  const e = editor.value
  if (!e) return
  testError.value = ''
  testResult.value = null
  let def: RuleDefinition
  try {
    def = definition(e)
  } catch {
    testError.value = t('customRules.invalidJson')
    return
  }
  const request: Record<string, unknown> = {
    method: sample.value.method,
    path: sample.value.path || '/',
    query: sample.value.query,
    headers: headersFromText(sample.value.headers),
    body: sample.value.body,
  }
  if (sample.value.client_ip.trim()) request.client_ip = sample.value.client_ip.trim()
  busy.value = true
  try {
    const r = await customRulesApi.dryRun(def, request)
    testResult.value = r.data.data
  } catch (err) {
    testError.value = apiError(err)
    errorRow.value = conditionIndexOf(testError.value)
  } finally {
    busy.value = false
  }
}

async function deleteRule(id: string) {
  if (!confirm(t('rules.confirmDelete'))) return
  notice.value = ''
  try {
    await customRulesApi.delete(id)
  } catch (err) {
    listError.value = apiError(err)
  }
  if (editor.value?.id === id) editor.value = null
  load()
}

onMounted(load)
</script>

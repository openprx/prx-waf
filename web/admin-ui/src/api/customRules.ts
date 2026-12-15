// Custom rule conditions as the engine stores them, and the editor rows that
// show them (A03).
//
// The editor must round-trip a stored rule losslessly: opening a rule and
// saving it unchanged sends back exactly what was loaded. Conditions the rows
// can show are parsed into rows; anything else (an unknown field, operator or
// value shape, extra keys) keeps the whole list in JSON mode, edited as text
// and saved as written. Fields and operators are the ones the engine's
// validator accepts (`crates/waf-engine/src/rules/engine.rs`).

export const CONDITION_FIELDS = [
  'ip',
  'path',
  'query',
  'method',
  'body',
  'cookie',
  'user_agent',
  'content_type',
  'content_length',
  'host',
  'header',
  'geo_country',
  'geo_iso',
  'geo_province',
  'geo_city',
  'geo_isp',
] as const

export const STRING_OPERATORS = [
  'eq',
  'ne',
  'contains',
  'not_contains',
  'starts_with',
  'ends_with',
  'contains_ci',
  'not_contains_ci',
  'starts_with_ci',
  'ends_with_ci',
  'regex',
  'cidr_match',
] as const
export const LIST_OPERATORS = ['in_list', 'not_in_list', 'in_list_ci', 'not_in_list_ci'] as const
export const NUMBER_OPERATORS = ['gt', 'lt', 'gte', 'lte'] as const
export const CONDITION_OPERATORS = [...STRING_OPERATORS, ...LIST_OPERATORS, ...NUMBER_OPERATORS] as const

export type ValueKind = 'string' | 'list' | 'number'

export function valueKind(operator: string): ValueKind {
  if ((LIST_OPERATORS as readonly string[]).includes(operator)) return 'list'
  if ((NUMBER_OPERATORS as readonly string[]).includes(operator)) return 'number'
  return 'string'
}

/** One editor row. `value` is the text the user edits: a list is one entry per line. */
export interface ConditionRow {
  field: string
  header: string
  operator: string
  value: string
}

/** A stored condition, as the API returns it. */
type StoredCondition = { field: unknown; operator: unknown; value: unknown }

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function rowOf(cond: unknown): ConditionRow | null {
  if (!isPlainObject(cond)) return null
  const keys = Object.keys(cond).sort()
  if (keys.join(',') !== 'field,operator,value') return null
  const { field, operator, value } = cond as StoredCondition
  let fieldName: string
  let header = ''
  if (typeof field === 'string' && field !== 'header' && (CONDITION_FIELDS as readonly string[]).includes(field)) {
    fieldName = field
  } else if (
    isPlainObject(field) &&
    Object.keys(field).length === 1 &&
    typeof field.header === 'string'
  ) {
    fieldName = 'header'
    header = field.header
  } else {
    return null
  }
  if (typeof operator !== 'string' || !(CONDITION_OPERATORS as readonly string[]).includes(operator)) return null
  const kind = valueKind(operator)
  let text: string
  if (kind === 'string' && typeof value === 'string') {
    text = value
  } else if (
    kind === 'list' &&
    Array.isArray(value) &&
    value.every((v) => typeof v === 'string' && !v.includes('\n'))
  ) {
    text = value.join('\n')
  } else if (kind === 'number' && typeof value === 'number' && Number.isSafeInteger(value)) {
    text = String(value)
  } else {
    return null
  }
  return { field: fieldName, header, operator, value: text }
}

/**
 * Rows for stored `conditions` (`null` is an empty list), or `null` when any
 * condition cannot be shown as a row without losing something.
 */
export function rowsFromConditions(conditions: unknown): ConditionRow[] | null {
  if (conditions === null || conditions === undefined) return []
  if (!Array.isArray(conditions)) return null
  const rows: ConditionRow[] = []
  for (const cond of conditions) {
    const row = rowOf(cond)
    if (!row) return null
    rows.push(row)
  }
  return rows
}

/** The stored form of one row. A number that does not parse is sent as text, so the validator names it. */
export function conditionOfRow(row: ConditionRow): Record<string, unknown> {
  const field = row.field === 'header' ? { header: row.header } : row.field
  const kind = valueKind(row.operator)
  let value: unknown = row.value
  if (kind === 'list') {
    value = row.value.split('\n').map((v) => v.trim()).filter((v) => v !== '')
  } else if (kind === 'number') {
    const n = Number(row.value.trim())
    value = row.value.trim() !== '' && Number.isSafeInteger(n) ? n : row.value
  }
  return { field, operator: row.operator, value }
}

export function conditionsOfRows(rows: ConditionRow[]): Record<string, unknown>[] {
  return rows.map(conditionOfRow)
}

/** Operators for which an empty string is a value someone can mean (equal to, or not equal to, ""). */
const BLANK_VALUE_OPERATORS: readonly string[] = ['eq', 'ne']

/**
 * The index of the first row that has no value where the operator needs one,
 * or `null`. The engine accepts such a row, but it is almost never meant:
 * `starts_with ""`, `contains ""` and `regex ""` match every request, so the
 * fresh row of a new rule saved untouched would block all traffic.
 */
export function firstBlankValueRow(rows: ConditionRow[]): number | null {
  const index = rows.findIndex((r) => !BLANK_VALUE_OPERATORS.includes(r.operator) && r.value.trim() === '')
  return index < 0 ? null : index
}

/** Structural equality of JSON values; object key order does not count, as in the database. */
export function sameJson(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false
    return a.every((v, i) => sameJson(v, b[i]))
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const ka = Object.keys(a)
    const kb = Object.keys(b)
    if (ka.length !== kb.length) return false
    return ka.every((k) => Object.prototype.hasOwnProperty.call(b, k) && sameJson(a[k], b[k]))
  }
  return false
}

/** The definition fields of a rule: what create and update take. */
export interface RuleDefinition {
  host_code: string
  name: string
  description: string | null
  priority: number
  enabled: boolean
  condition_op: string
  conditions: unknown
  action: string
  action_status: number
  action_msg: string | null
  script: string | null
}

export const DEFINITION_KEYS: (keyof RuleDefinition)[] = [
  'host_code',
  'name',
  'description',
  'priority',
  'enabled',
  'condition_op',
  'conditions',
  'action',
  'action_status',
  'action_msg',
  'script',
]

/** The definition of a listed rule, exactly as stored. */
export function definitionOf(row: Record<string, any>): RuleDefinition {
  const out = {} as Record<string, unknown>
  for (const key of DEFINITION_KEYS) out[key] = row[key] ?? null
  return out as unknown as RuleDefinition
}

/** `{ "x-api-key": "a" }` from `X-Api-Key: a` lines; a line without a colon is skipped. */
export function headersFromText(text: string): Record<string, string> {
  const headers: Record<string, string> = {}
  for (const line of text.split('\n')) {
    const at = line.indexOf(':')
    if (at <= 0) continue
    const name = line.slice(0, at).trim().toLowerCase()
    if (name) headers[name] = line.slice(at + 1).trim()
  }
  return headers
}

/** The condition index a validator message names (`condition 2: ...`), if any. */
export function conditionIndexOf(message: string): number | null {
  const m = /condition (\d+):/.exec(message)
  return m ? Number(m[1]) : null
}

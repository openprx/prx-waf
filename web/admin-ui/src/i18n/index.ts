import { watch } from 'vue'
import { createI18n } from 'vue-i18n'
import en from './en'
import zh from './zh'
import ru from './ru'
import ka from './ka'
import ja from './ja'
import ko from './ko'
import es from './es'
import fr from './fr'
import de from './de'
import ar from './ar'

// Every locale must carry every key of `en`. A missing key would show
// English (the fallback) in the middle of a translated page, so it fails
// `npm run typecheck` (run by CI) instead: the error points at the locale in
// `messages` below and names the missing key.
type Shape<T> = { [K in keyof T]: T[K] extends string ? string : Shape<T[K]> }
type Messages = Shape<typeof en>

const messages: Record<string, Messages> = { en, zh, ru, ka, ja, ko, es, fr, de, ar }

/** Locales written right to left. */
const RTL_LOCALES = new Set(['ar'])

const stored = localStorage.getItem('locale')

export const i18n = createI18n({
  legacy: false,
  locale: stored && stored in messages ? stored : 'en',
  fallbackLocale: 'en',
  messages,
})

/**
 * Keeps `<html lang>` and `<html dir>` in step with the UI locale, so screen
 * readers pick the right voice and Arabic lays out right to left.
 */
function applyDocumentLocale(locale: string): void {
  const root = document.documentElement
  root.lang = locale
  root.dir = RTL_LOCALES.has(locale) ? 'rtl' : 'ltr'
}

watch(i18n.global.locale, applyDocumentLocale, { immediate: true })

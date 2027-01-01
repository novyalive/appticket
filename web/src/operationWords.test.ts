// How an entry of operation says how the product runs.
import { afterAll, beforeAll, expect, it, vi } from 'vitest'
import type { SecurityRecordEntry } from './api/client'
import type { Catalog } from './i18n/catalog'
import en from './i18n/locales/en.json'
import itCatalog from './i18n/locales/it.json'
import { createI18n, type I18n } from './i18n/translate'
import { operationWords } from './operationWords'
import { detailWords } from './securityRecordWords'

let english: I18n
let italian: I18n
beforeAll(() => {
  vi.stubGlobal('navigator', { languages: [], language: '' })
  english = createI18n({ locale: 'en', catalog: en as Catalog }, () => {})
  italian = createI18n({ locale: 'it', catalog: itCatalog as Catalog }, () => {})
})
afterAll(() => {
  vi.unstubAllGlobals()
})

const entry = (kind: SecurityRecordEntry['kind'], before: object | null, after: object | null): SecurityRecordEntry => ({
  id: 'e', category: 'operation', severity: 'error', kind, at: '2026-01-05T09:00:00Z', by_whom: 'core', by_agent_id: null,
  by_name: null, address: null, concerns: 'core', concerns_id: null, concerns_name: null, sign_in_method: null,
  refused_for: null, known_browser: null, before: before as SecurityRecordEntry['before'], after: after as SecurityRecordEntry['after'], customers: [], mentioned: [],
})
const since = '2026-01-05T08:00:00Z'

it.each<[string, SecurityRecordEntry, (at: string) => string[]]>([
  ['a start', entry('core.started', null, { core_id: 'c', version: '1.2.3' }), () => ['Version: 1.2.3']],
  ['an end without stopping', entry('core.stopped_unexpectedly', null, { core_id: 'c', version: '1.2.3', last_seen_at: since }),
    (at) => ['Version: 1.2.3', `Last at work: ${at}`]],
  ['an upgrade', entry('core.upgraded', { version: '1.2.3' }, { version: '1.3.0', migrations: { first: 101, last: 104, count: 4 } }),
    () => ['Version: from 1.2.3 to 1.3.0', '4 changes applied to the database, from number 101 to 104']],
  ['an upgrade from a version that nobody kept', entry('core.upgraded', { version: null }, { version: '1.3.0', migrations: { first: 101, last: 101, count: 1 } }),
    () => ['Version: 1.3.0', '1 change applied to the database, number 101']],
  ['a fault that begins', entry('mail_reading.fault_began', null, { failing_since: since, reason: 'credentials_refused' }),
    (at) => ['It did not take the user name or the password', `Not working since ${at}`]],
  ['a fault with a reason of a later version', entry('mail_reading.fault_began', null, { failing_since: since, reason: 'something_new' }),
    (at) => [`Not working since ${at}`]],
  ['a fault that ends', entry('mail_reading.fault_ended', null, { failing_since: since, lasted_seconds: 7500, ended_by: 'works_again' }),
    (at) => ['It works again', `It had not worked since ${at}: 2 h 05`]],
  ['an add-on switched off meanwhile', entry('addon.fault_ended', null, { failing_since: since, lasted_seconds: 50, ended_by: 'switched_off' }),
    (at) => ['It was switched off', `It had not worked since ${at}: less than 1 min`]],
  ['events that ended undelivered', entry('addon.events_undelivered', null, { events: 1, in_all: 5 }),
    () => ['1 event since the last such entry, 5 in all']],
  ['entries removed', entry('security_record.entries_removed', null, { removed: { configuration: 2, security: 31 } }),
    () => ['Security 31, Configuration 2']],
  ['a setting that is missing', entry('setting.missing', null, { setting: 'HD_IMAP_URL' }), () => ['HD_IMAP_URL']],
  ['another installation\'s key', entry('installation_key.mismatch_began', null, { setting: 'HD_INSTALLATION_KEY' }),
    () => ['HD_INSTALLATION_KEY']],
])('%s', (_, given, lines) => {
  expect(operationWords(english, given)).toEqual(lines(english.formatTime(since)))
  // Nothing else writes under it, and no line is missing in another language.
  expect(detailWords(english.t, given)).toEqual([])
  expect(operationWords(italian, given)).toHaveLength(lines('').length)
})

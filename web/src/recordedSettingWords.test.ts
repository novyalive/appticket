// How an entry of configuration says what a setting was before and after.
import { afterAll, beforeAll, expect, it, vi } from 'vitest'
import type { SecurityRecordEntry } from './api/client'
import type { Catalog } from './i18n/catalog'
import en from './i18n/locales/en.json'
import itCatalog from './i18n/locales/it.json'
import { createI18n, type I18n } from './i18n/translate'
import { settingWords } from './recordedSettingWords'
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
  id: 'e', category: 'configuration', severity: 'notice', kind, at: '2026-01-05T09:00:00Z', by_whom: 'agent', by_agent_id: 'a',
  by_name: 'Ada', address: '192.0.2.1', concerns: 'sla', concerns_id: 'b', concerns_name: 'Premium', sign_in_method: null,
  refused_for: null, known_browser: null, before: before as SecurityRecordEntry['before'], after: after as SecurityRecordEntry['after'], customers: [], mentioned: [],
})
const hours = (amount: number) => ({ amount, unit: 'hours' })
const noTime = { first_response: null, solution: null, at_all_hours: false }

it.each<[string, SecurityRecordEntry, string[]]>([
  ['an SLA made', entry('sla.created', null, {
    is_default: true, national_holidays_closed: true, closed_days: ['2026-12-24'],
    coverage: ['monday', 'tuesday', 'wednesday'].map((day) => ({ day, opens: '08:30', closes: '18:00' })),
    times: {
      low: noTime, normal: { ...noTime, solution: hours(8) }, high: noTime,
      urgent: { first_response: hours(1), solution: hours(4), at_all_hours: true },
    },
  }), ['Default', 'Coverage: Monday to Wednesday from 08:30 to 18:00', 'National holidays closed: yes',
    'Closed days listed: 24 Dec 2026', 'Urgent, first response: 1 hour', 'Urgent, solution: 4 hours', 'Urgent, at all hours: yes',
    'Normal, solution: 8 hours']],
  ['an SLA edited', entry('sla.edited',
    { closed_days: [], times: { urgent: { solution: hours(4) }, low: { first_response: null, at_all_hours: false } } },
    { closed_days: ['2026-12-24'], times: { urgent: { solution: hours(2) }, low: { first_response: hours(8), at_all_hours: true } } }),
  ['Closed days listed: from none to 24 Dec 2026', 'Urgent, solution: from 4 hours to 2 hours',
    'Low, first response: from none to 8 hours', 'Low, at all hours: from no to yes']],
  ['an SLA renamed', entry('sla.renamed', { name: 'Gold' }, { name: 'Premium' }), ['Name: from Gold to Premium']],
  ['the first default SLA', entry('sla.made_default', null, { sla_id: 'b', sla_name: 'Premium' }), ['SLA: Premium']],
  ['an SLA retired', entry('sla.retired', { retired: false }, { retired: true }), []],
  ['the settings of the SLAs', entry('sla_settings.changed',
    { time_zone: 'Europe/Rome', at_risk_below_percent: 25 }, { time_zone: 'Europe/Lisbon', at_risk_below_percent: 0 }),
  ['Time zone: from Europe/Rome to Europe/Lisbon', 'Threshold for at risk: from 25% to 0%']],
  ['the inbox time limit removed', entry('inbox_time_limit.changed', { limit: hours(4) }, { limit: null }), ['Limit: from 4 hours to none']],
  ['how many new tickets one address opens', entry('new_ticket_limit.changed', { new_tickets_an_hour: 20 }, { new_tickets_an_hour: 1000 }),
    ['New tickets within an hour: from 20 to 1000']],
  ['a topic made', entry('topic.created', null,
    { names: { en: 'Unlock', it: 'Sblocco' }, parent_id: 'p', parent_path: 'Account', seen_by_requesters: true }),
  ['Name (English): Unlock', 'Name (Italiano): Sblocco', 'Under: Account', 'Visible to requesters']],
  ['a topic renamed in one language', entry('topic.renamed', { names: { en: 'Unlock' } }, { names: { en: 'Unlocking' } }),
    ['Name (English): from Unlock to Unlocking']],
  ['a topic moved to the top', entry('topic.moved',
    { parent_id: 'p', parent_path: 'Account' }, { parent_id: null, parent_path: null }),
  ['Under: from Account to At the top of the list']],
  ['a topic hidden', entry('topic.visibility_changed', { seen_by_requesters: true }, { seen_by_requesters: false }),
    ['Hidden from requesters']],
  ['a topic retired', entry('topic.retired', { retired: false }, { retired: true }), []],
  ['a topic retired with those under it', entry('topic.retired', { retired: false }, { retired: true, retired_with_it: [
    { topic_id: 'u', topic_path: 'Account › Unlock' }, { topic_id: 'p', topic_path: 'Account › Unlock › By phone' }], retired_with_it_count: 2 }),
  ['Retired with it: Account › Unlock, Account › Unlock › By phone']],
  ['a topic retired with more than the entry names', entry('topic.retired', { retired: false }, { retired: true,
    retired_with_it: [{ topic_id: 'u', topic_path: 'Account › Unlock' }], retired_with_it_count: 23 }),
  ['Retired with it: Account › Unlock… (23 in all)']],
  ['an asset kind edited', entry('asset_kind.edited',
    { name: 'Laptop', moves_with_holder: false, icon: 'generic' }, { name: 'Notebook', moves_with_holder: true, icon: 'laptop' }),
  ['Name: from Laptop to Notebook', 'Where its assets are: from Stays at its site to Moves with its holder',
    'Icon: from Generic to Laptop']],
  ['a first display name', entry('addon.display_name_changed', { display_name: null }, { display_name: 'Watchtower' }),
    ['Display name: from none to Watchtower']],
  ['the order for live details', entry('live_details_order.changed',
    { addons: ['atlas', 'watchtower'] }, { addons: ['watchtower', 'atlas'] }),
  ['Order: from atlas, watchtower to watchtower, atlas']],
])('%s', (_, changed, lines) => {
  expect(settingWords(english, changed)).toEqual(lines)
  // Said once, by one of the two.
  expect(detailWords(english.t, changed)).toEqual([])
})

it('reads in Italian', () => {
  const limit = entry('inbox_time_limit.changed', { limit: null }, { limit: hours(4) })
  expect(settingWords(italian, limit)).toEqual(['Limite: da nessuno a 4 ore'])
})

it('says nothing of an entry of another category', () => {
  const renamed = { ...entry('role.renamed', { name: 'Front desk' }, { name: 'Reception' }), category: 'security' as const }
  expect(settingWords(english, renamed)).toEqual([])
})

// How the record reads for changes to customers, requesters, sites, assets and services, for imports and for what
// an add-on changed.
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import type { Catalog } from './i18n/catalog'
import type { SecurityRecordEntry } from './api/client'
import en from './i18n/locales/en.json'
import itCatalog from './i18n/locales/it.json'
import { createI18n, type I18n } from './i18n/translate'
import { cardWords, concernedNowWords } from './recordedCardWords'
import { concernsWords, kindWords } from './securityRecordWords'

let words: I18n
let inItalian: I18n
beforeAll(() => {
  vi.stubGlobal('navigator', { languages: [], language: '' })
  words = createI18n({ locale: 'en', catalog: en as Catalog }, () => {})
  inItalian = createI18n({ locale: 'it', catalog: itCatalog as Catalog }, () => {})
})
afterAll(() => {
  vi.unstubAllGlobals()
})

const entry = (kind: SecurityRecordEntry['kind'], said: Partial<SecurityRecordEntry> = {}): SecurityRecordEntry => ({
  id: 'e', category: 'configuration', severity: 'notice', kind, at: '2026-01-05T09:00:00Z', by_whom: 'agent', by_agent_id: 'a',
  by_name: 'Marco', address: null, concerns: 'requester', concerns_id: 'r-1', concerns_name: null, sign_in_method: null,
  refused_for: null, before: null, after: null, customers: [], mentioned: [], ...said,
})
const brightfield = { id: 'c-1', name: 'Brightfield', is_help_desk: false }
const oakmont = { id: 'c-2', name: 'Oakmont', is_help_desk: false }
const ada = { id: 'r-1', name: 'Ada Fenwright', customer_name: 'Brightfield', became: null }

describe('a change to what the help desk serves', () => {
  it('names the fields and not what they hold', () => {
    const edited = entry('customer.edited', { concerns: 'customer', after: { fields: ['phone', 'tax_id'] } })
    expect(kindWords(words.t, edited)).toBe('Customer edited')
    expect(cardWords(words, edited)).toEqual(['Fields: phone number, tax identifier'])
    expect(cardWords(inItalian, edited)).toEqual(['Campi: numero di telefono, identificativo fiscale'])
    // A field that a later core names, read by a page still open.
    expect(cardWords(words, entry('site.edited', { concerns: 'site', after: { fields: ['floor'] } }))).toEqual(['Fields: floor'])
  })

  it('says for what the core made a requester', () => {
    const made = (from: string) =>
      entry('requester.created', { by_whom: 'core', after: { customer_id: 'c-1', from }, customers: [brightfield], mentioned: [ada] })
    expect(cardWords(words, made('incoming_mail'))).toEqual(['Customer: Brightfield', 'For an incoming e-mail'])
    expect(cardWords(words, made('portal'))).toEqual(['Customer: Brightfield', 'At a first sign-in to the portal'])
  })

  it('names the customers of a requester who was moved', () => {
    const moved = entry('requester.moved', {
      before: { customer_id: 'c-1' }, after: { customer_id: 'c-2' }, customers: [brightfield, oakmont],
    })
    expect(cardWords(words, moved)).toEqual(['Customer: from Brightfield to Oakmont'])
  })

  it('names the departed requester whose address it was, and the asset linked into', () => {
    const cleo = { id: 'r-9', name: 'Cleo Marsh', customer_name: 'Oakmont', became: 'departed' as const }
    const added = entry('requester.address_added', { after: { address_from_requester_id: 'r-9' }, mentioned: [ada, cleo] })
    expect(cardWords(words, added)).toEqual(['The address was of Cleo Marsh, Departed'])
    const server = { id: 'x-2', name: 'SRV-01', customer_name: 'Brightfield', became: null }
    const linked = entry('asset.linked_into', {
      concerns: 'asset', concerns_id: 'x-1', after: { into_asset_id: 'x-2', addon: 'scanner' }, mentioned: [server],
    })
    expect(cardWords(words, linked)).toEqual(['Asset: SRV-01', 'Add-on: scanner'])
  })

  it('counts what an import did', () => {
    const after = { customers: { created: 2, edited: 1 }, requesters: { created: 1, edited: 0 } }
    const applied = entry('import.applied', { concerns: 'import', concerns_id: null, after })
    expect(cardWords(words, applied)).toEqual(['Added: 2 customers, 1 requester', 'Edited: 1 customer'])
    expect(cardWords(inItalian, applied)).toEqual(['Aggiunte: 2 clienti, 1 richiedente', 'Modifiche: 1 cliente'])
    expect(concernsWords(words.t, applied)).toBe('An import')
  })

  it('counts what an add-on changed, and says from when to when', () => {
    const [from, until] = ['2026-01-05T09:00:00Z', '2026-01-05T09:02:00Z']
    const run = entry('addon.assets_changed', {
      by_whom: 'addon', concerns: 'addon', concerns_name: 'scanner', after: { assets: { created: 3, retired: 1 }, from, until },
    })
    expect(cardWords(words, run)).toEqual([
      'Added: 3 assets', 'Retired: 1 asset', `From ${words.formatTime(from)} to ${words.formatTime(until)}`,
    ])
  })

  it('leaves the other entries to the others', () => {
    expect(cardWords(words, entry('sla.renamed', { concerns: 'sla', before: { name: 'A' }, after: { name: 'B' } }))).toEqual([])
  })
})

describe('what an entry concerns', () => {
  const concerned = (became: 'departed' | 'merged' | 'retired' | 'offboarded' | null, of: string | null = 'Brightfield') =>
    concernedNowWords(words.t, { concerns_id: 'r-1', mentioned: [{ id: 'r-1', name: 'Ada', customer_name: of, became }] })

  it('has the name of now, whose it is and what became of it', () => {
    expect(concerned(null)).toEqual({ name: 'Ada', about: ['Of Brightfield'] })
    expect(concerned('departed')).toEqual({ name: 'Ada', about: ['Of Brightfield', 'Departed'] })
    expect(concerned('merged')).toEqual({ name: 'Ada', about: ['Of Brightfield', 'Merged since into the requester shown'] })
    expect(concerned('retired')).toEqual({ name: 'Ada', about: ['Of Brightfield', 'Retired'] })
    expect(concerned('offboarded', null)).toEqual({ name: 'Ada', about: ['Offboarded'] })
  })

  it('is only said to be a requester without a name and an address, and an agent has the name of then', () => {
    const nameless = { concerns_id: 'r-1', mentioned: [{ id: 'r-1', name: null, customer_name: 'Brightfield', became: 'departed' as const }] }
    expect(concernedNowWords(words.t, nameless)).toEqual({ name: null, about: ['Of Brightfield', 'Departed'] })
    expect(concernsWords(words.t, { concerns: 'requester', concerns_name: null })).toBe('A requester')
    expect(concernedNowWords(words.t, { concerns_id: 'b', mentioned: [] })).toEqual({ name: null, about: [] })
  })
})

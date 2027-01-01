// How an entry of the category tickets says what was done on the ticket.
import { afterAll, beforeAll, expect, it, vi } from 'vitest'
import type { SecurityRecordEntry } from './api/client'
import type { Catalog } from './i18n/catalog'
import en from './i18n/locales/en.json'
import itCatalog from './i18n/locales/it.json'
import { createI18n, type I18n } from './i18n/translate'
import { byWhomWords, concernsWords, detailWords, kindWords, securityRecordKinds } from './securityRecordWords'
import { ticketWorkWords } from './ticketWorkWords'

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
  id: 'e', category: 'tickets', severity: 'informational', kind, at: '2026-01-05T09:00:00Z', by_whom: 'agent', by_agent_id: 'a',
  by_name: 'Ada', address: null, concerns: 'ticket', concerns_id: 't', concerns_name: '1207', sign_in_method: null,
  refused_for: null, known_browser: null, before: before as SecurityRecordEntry['before'], after: after as SecurityRecordEntry['after'],
  customers: [{ id: 'o', name: 'Oakmont', is_help_desk: false }], mentioned: [],
})

it.each<[string, SecurityRecordEntry, string[], string[]]>([
  ['a ticket opened', entry('ticket.opened', null, {
    origin: 'mail', customer_id: 'o', priority: 'high', topic_id: 'n', topic_path: 'Network > Wi-Fi',
  }), ['Origin: Mail', 'Customer: Oakmont', 'Priority: High', 'Topic: Network > Wi-Fi'],
  ['Origine: E-mail', 'Cliente: Oakmont', 'Priorità: Alta', 'Argomento: Network > Wi-Fi']],
  ['a ticket put in waiting', entry('ticket.state_changed', { state: 'open' }, { state: 'waiting', waiting_reason: 'customer' }),
    ['State: from Open to Waiting', 'Waiting reason: Waiting for the customer'], ['Stato: da Aperto a In attesa', 'Motivo dell\'attesa: In attesa del cliente']],
  ['a ticket resolved', entry('ticket.state_changed', { state: 'open' }, { state: 'resolved' }),
    ['State: from Open to Resolved'], ['Stato: da Aperto a Risolto']],
  ['another reason to wait', entry('ticket.waiting_reason_changed', { waiting_reason: 'customer' }, { waiting_reason: 'third_party' }),
    ['Waiting reason: from Waiting for the customer to Waiting for a supplier or another third party'], ['Motivo dell\'attesa: da In attesa del cliente a In attesa di un fornitore o di un altro terzo']],
  ['another priority', entry('ticket.priority_changed', { priority: 'low' }, { priority: 'urgent' }),
    ['Priority: from Low to Urgent'], ['Priorità: da Bassa a Urgente']],
  ['the first topic', entry('ticket.topic_changed', { topic_id: null, topic_path: null }, { topic_id: 'n', topic_path: 'Network' }),
    ['Topic: from none to Network'], ['Argomento: da nessuno a Network']],
  ['a ticket assigned', entry('ticket.assignee_changed', { assignee_id: null, assignee_name: null }, { assignee_id: 'b', assignee_name: 'Marco' }),
    ['Assignee: from Unassigned to Marco'], ['Assegnatario: da Non assegnato a Marco']],
  ['a ticket left to nobody', entry('ticket.assignee_changed', { assignee_id: 'b', assignee_name: 'Marco' },
    { assignee_id: null, assignee_name: null, because: 'agent_deactivated' }),
  ['Assignee: from Marco to Unassigned', 'The agent was deactivated'],
  ['Assegnatario: da Marco a Non assegnato', "L'operatore è stato disattivato"]],
  ['another customer, and one that is gone', entry('ticket.customer_changed', { customer_id: 'gone' }, { customer_id: 'o' }),
    ['Customer: from a customer no longer there to Oakmont'], ['Cliente: da un cliente che non c\'è più a Oakmont']],
  ['a reply', entry('ticket.reply_sent', null, null), [], []],
  ['a note', entry('ticket.note_added', null, null), [], []],
])('says %s', (_, told, inEnglish, inItalian) => {
  expect(ticketWorkWords(english, told)).toEqual(inEnglish)
  expect(ticketWorkWords(italian, told)).toEqual(inItalian)
  // Nothing twice: these values are told here alone.
  expect(detailWords(english.t, told)).toEqual([])
  expect(concernsWords(english.t, told)).toContain('1207')
})

it('says nothing of an entry of another category', () => {
  expect(ticketWorkWords(english, { ...entry('ticket.passage_removed', null, null), category: 'security' })).toEqual([])
})

it('names each kind, and whoever did it', () => {
  const kinds = securityRecordKinds.find(({ subject }) => subject === 'tickets')?.kinds ?? []
  expect(kinds).toHaveLength(9)
  for (const { t } of [english, italian]) {
    expect(new Set(kinds.map((kind) => kindWords(t, entry(kind, null, null)))).size).toBe(9)
  }
  expect(byWhomWords(english.t, { by_whom: 'addon', by_name: 'watchtower' })).toBe('watchtower')
  expect(byWhomWords(english.t, { by_whom: 'message', by_name: null })).toBe('A message received')
  expect(byWhomWords(italian.t, { by_whom: 'message', by_name: null })).toBe('Un messaggio ricevuto')
})

// How an entry of the activity record reads: what happened and how, what changed from what to what, who
// did it and what it concerns.
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import type { Catalog } from './i18n/catalog'
import type { SecurityRecordEntry } from './api/client'
import en from './i18n/locales/en.json'
import itCatalog from './i18n/locales/it.json'
import { createI18n, type I18n } from './i18n/translate'
import { byWhomWords, concernsWords, detailWords, exportWords, kindWords, securityRecordKinds, tokenEndWords } from './securityRecordWords'

let t: I18n['t']
let tIt: I18n['t']
beforeAll(() => {
  vi.stubGlobal('navigator', { languages: [], language: '' })
  t = createI18n({ locale: 'en', catalog: en as Catalog }, () => {}).t
  tIt = createI18n({ locale: 'it', catalog: itCatalog as Catalog }, () => {}).t
})
afterAll(() => {
  vi.unstubAllGlobals()
})

/** An entry that says nothing more than its kind, but for what `said` gives it. */
const entry = (kind: SecurityRecordEntry['kind'], said: object = {}): SecurityRecordEntry => ({
  id: 'e', category: 'security', severity: 'notice', kind, at: '2026-01-05T09:00:00Z', by_whom: 'agent', by_agent_id: 'a', by_name: 'Ada',
  address: null, concerns: 'agent', concerns_id: 'b', concerns_name: 'Bo', sign_in_method: null,
  refused_for: null, known_browser: null, before: null, after: null, customers: [], mentioned: [], ...said,
})

const brightfield = { id: 'c-1', name: 'Brightfield', is_help_desk: false }
const oakmont = { id: 'c-2', name: 'Oakmont', is_help_desk: false }
const all = { customer_access: { kind: 'all' } }
const list = (...ids: string[]) => ({ customer_access: { kind: 'list', customer_ids: ids } })

describe('an entry of the activity record', () => {
  it.each([
    ['agent.signed_in', 'password', null, 'Signed in', 'With a local password'],
    ['agent.signed_in', 'openid_connect', null, 'Signed in', 'Through the identity provider'],
    ['agent.sign_in_failed', 'password', null, 'Sign-in failed', 'With a local password'],
    ['agent.sign_in_refused', 'password', ['account'], 'Attempts refused', 'Too many failed sign-ins for the account'],
    ['agent.sign_in_refused', 'password', ['address'], 'Attempts refused', 'Too many failed sign-ins from the address'],
    ['agent.sign_in_refused', 'password', ['account', 'address'], 'Attempts refused',
      'Too many failed sign-ins for the account and from the address'],
    ['agent.signed_out', null, null, 'Signed out', null],
  ] as const)('%s, %s, %s', (kind, sign_in_method, refused_for, what, detail) => {
    expect(kindWords(t, { kind })).toBe(what)
    const said = { sign_in_method, refused_for: refused_for && [...refused_for] }
    expect(detailWords(t, entry(kind, said))).toEqual(detail ? [detail] : [])
  })

  it('says whether the browser refused was a known one, which an entry from before does not', () => {
    const lines = (known_browser: boolean | null, words = t) =>
      detailWords(words, entry('agent.sign_in_refused', { sign_in_method: 'password', refused_for: ['account'], known_browser }))
    expect(lines(true)).toEqual(['Too many failed sign-ins for the account', 'From a known browser'])
    expect(lines(false)).toEqual(['Too many failed sign-ins for the account', 'Not from a known browser'])
    expect(lines(null)).toEqual(['Too many failed sign-ins for the account'])
    expect(lines(true, tIt)).toEqual(["Troppi accessi non riusciti per l'account", "Da un browser conosciuto"])
    expect(lines(false, tIt)).toEqual(["Troppi accessi non riusciti per l'account", "Non da un browser conosciuto"])
  })

  it('says how long the record was kept before and after a change', () => {
    const kind = 'security_record.retention_changed'
    expect(kindWords(t, { kind })).toBe('Retention time changed')
    expect(detailWords(t, entry(kind, { before: { retention_months: 12 }, after: { retention_months: 6 } })))
      .toEqual(['Of the entries of security', 'From 12 months to 6 months'])
    const others = { before: { other_entries_retention_months: 3 }, after: { other_entries_retention_months: 1 } }
    expect(detailWords(t, entry(kind, others))).toEqual(['Of the other entries', 'From 3 months to 1 month'])
    expect(concernsWords(t, { concerns: 'security_record', concerns_name: null })).toBe('The activity record')
    expect(concernsWords(t, { concerns: 'syslog_server', concerns_name: null })).toBe('The syslog server')
  })

  it('says whether tickets and requesters are anonymised by themselves, after how long, and how many were', () => {
    const kind = 'personal_data.retention_changed'
    expect(kindWords(t, { kind })).toBe('Anonymising by itself changed')
    const change = { before: { on: false, retention_months: 12 }, after: { on: true, retention_months: 6 } }
    expect(detailWords(t, entry(kind, change))).toEqual([
      'Anonymised by themselves: from Off to On', 'Retention time: from 12 months to 6 months',
    ])
    expect(detailWords(t, entry(kind, { before: { on: true }, after: { on: false } })))
      .toEqual(['Anonymised by themselves: from On to Off'])
    expect(detailWords(t, entry(kind, { before: { confirmed: false }, after: { confirmed: true } })))
      .toEqual(['Anonymised by themselves: from Waiting to be confirmed to Confirmed'])
    const run = entry('personal_data.anonymised', { after: { tickets: 1, requesters: 2 } })
    expect(detailWords(t, run)).toEqual(['1 closed ticket', '2 departed requesters'])
    expect(detailWords(tIt, run)).toEqual(['1 ticket chiuso', '2 richiedenti usciti'])
  })

  it('says the same of discarded messages and of the originals of e-mails', () => {
    const change = { before: { discarded_on: false, discarded_retention_days: 30 }, after: { discarded_on: true, discarded_retention_days: 1 } }
    expect(detailWords(t, entry('personal_data.retention_changed', change))).toEqual([
      'Discarded messages anonymised by themselves: from Off to On', 'Retention time of discarded messages: from 30 days to 1 day',
    ])
    const confirmed = { before: { discarded_confirmed: false }, after: { discarded_confirmed: true } }
    expect(detailWords(t, entry('personal_data.retention_changed', confirmed)))
      .toEqual(['Discarded messages anonymised by themselves: from Waiting to be confirmed to Confirmed'])
    const run = entry('personal_data.anonymised', { after: { tickets: 0, requesters: 0, discarded_messages: 3, originals: 1 } })
    expect(detailWords(t, run)).toEqual(['3 discarded messages', '1 stored original of an e-mail'])
  })

  it('says what was chosen in the guided step after an upgrade', () => {
    const kind = 'personal_data.upgrade_step_confirmed'
    const off = { on: false, retention_months: 12, discarded_on: false, discarded_retention_days: 30 }
    const step = (after: object) => detailWords(t, entry(kind, { before: off, after }))
    expect(step({ ...off, on: true, retention_months: 24, originals: 2 })).toEqual([
      'Anonymised by themselves: from Off to On', 'Retention time: from 12 months to 24 months',
      'Discarded messages anonymised by themselves: Off', 'Retention time of discarded messages: 30 days', '2 stored originals of e-mails',
    ])
  })

  it('names who did it, or says that nobody is known to have', () => {
    expect(byWhomWords(t, { by_whom: 'agent', by_name: 'Ada' })).toBe('Ada')
    expect(byWhomWords(t, { by_whom: 'nobody', by_name: null })).toBe('Nobody known')
    expect(byWhomWords(t, { by_whom: 'command_line', by_name: null })).toBe('The command line')
    expect(byWhomWords(t, { by_whom: 'addon', by_name: null })).toBe('The add-on itself')
  })

  it('names what it concerns, or says that no agent has the account', () => {
    expect(concernsWords(t, { concerns: 'agent', concerns_name: 'Ada' })).toBe('Ada')
    expect(concernsWords(t, { concerns: 'unknown_account', concerns_name: null })).toBe('An account no agent has')
    expect(concernsWords(t, { concerns: 'role', concerns_name: 'Front desk' })).toBe('Front desk')
    expect(concernsWords(t, { concerns: 'new_agents', concerns_name: null })).toBe('New agents')
    expect(concernsWords(t, { concerns: 'addon', concerns_name: 'watchtower' })).toBe('watchtower')
    expect(concernsWords(t, { concerns: 'local_sign_in', concerns_name: null })).toBe('Local sign-in')
    expect(concernsWords(t, { concerns: 'portal_email_link', concerns_name: null })).toBe("The portal's e-mail link")
    expect(concernsWords(t, { concerns: 'figures_per_agent', concerns_name: null })).toBe('Figures per agent')
  })
})

describe('an entry of a change', () => {
  it.each<[string, SecurityRecordEntry, string, string[]]>([
    ['an agent added', entry('agent.added', {
      after: { email: 'bo@example.com', role_id: 'r', role_name: 'Agent', ...all, has_local_password: true },
    }), 'Agent added', ['E-mail: bo@example.com', 'Role: Agent', 'Customer access: all customers', 'With a local password']],
    ['an agent added at a first sign-in', entry('agent.added', {
      by_whom: 'core', by_name: null,
      after: { email: 'vera@example.com', role_id: 'r', role_name: 'Agent', ...list(), has_local_password: false },
    }), 'Agent added', ['E-mail: vera@example.com', 'Role: Agent', 'Customer access: no customer',
      'Without a local password', 'At a sign-in through the identity provider']],
    ['an agent edited', entry('agent.edited', {
      before: { name: 'Bo', email: 'bo@example.com' }, after: { name: 'Bo Lund', email: 'lund@example.com' },
    }), 'Agent edited', ['Name: from Bo to Bo Lund', 'E-mail: from bo@example.com to lund@example.com']],
    ['another role', entry('agent.role_changed', {
      before: { role_id: 'r', role_name: 'Agent' }, after: { role_id: 's', role_name: 'Administrator' },
    }), 'Role of the agent changed', ['Role: from Agent to Administrator']],
    ['a password changed', entry('agent.password_changed', {
      before: { has_local_password: true }, after: { has_local_password: true },
    }), 'Password changed', []],
    ['a password reset', entry('agent.password_reset', {
      before: { has_local_password: true }, after: { has_local_password: true },
    }), 'Password reset', []],
    ['a first password', entry('agent.password_reset', {
      before: { has_local_password: false }, after: { has_local_password: true },
    }), 'Password reset', ['They had no local password before']],
    ['a link to choose a password', entry('agent.password_link_sent', { by_whom: 'nobody', by_name: null }),
      'Link to choose a new password sent', []],
    ['a password chosen with a link', entry('agent.password_chosen_with_link', {
      before: { has_local_password: true }, after: { has_local_password: true },
    }), 'Password chosen with a link', []],
    ['a password removed', entry('agent.password_removed', {
      before: { has_local_password: true }, after: { has_local_password: false },
    }), 'Local password removed', []],
    ['two-step sign-in set up', entry('agent.two_step_set_up', {}), 'Two-step sign-in set up', []],
    ['another app in the place of the one before', entry('agent.two_step_app_changed', {}), 'Authenticator app changed', []],
    ['new recovery codes', entry('agent.recovery_codes_made', {}), 'New recovery codes made', []],
    ['two-step sign-in removed', entry('agent.two_step_removed', {}), 'Two-step sign-in removed', []],
    ['two-step sign-in reset', entry('agent.two_step_reset', {}), 'Two-step sign-in reset', []],
    ['a wrong code', entry('agent.sign_in_code_failed', { by_whom: 'nobody', by_name: null }), 'Wrong sign-in code', []],
    ['a recovery code used', entry('agent.recovery_code_used', { after: { recovery_codes_left: 1 } }),
      'Recovery code used', ['1 recovery code left']],
    ['an identity linked', entry('agent.identity_linked', {
      by_whom: 'core', by_name: null,
      before: { identity_providers: ['https://old.example.com'] },
      after: { identity_providers: ['https://login.example.com', 'https://old.example.com'] },
    }), 'Identity linked', ['Identity provider: https://login.example.com', 'At a sign-in through the identity provider']],
    ['an identity unlinked', entry('agent.identity_unlinked', {
      before: { identity_providers: ['https://login.example.com'] }, after: { identity_providers: [] },
    }), 'Identity unlinked', ['Identity provider: https://login.example.com']],
    ['an agent deactivated', entry('agent.deactivated', {
      before: { deactivated: false }, after: { deactivated: true },
    }), 'Agent deactivated', []],
    ['an agent reactivated', entry('agent.reactivated', {
      before: { deactivated: true }, after: { deactivated: false },
    }), 'Agent reactivated', []],
    ['a role created', entry('role.created', { after: { permissions: ['tickets.reply', 'inbox.triage'] } }),
      'Role added', ['Permissions: Reply to requesters, Sort the inbox']],
    ['a role that only reads', entry('role.created', { after: { permissions: [] } }), 'Role added', ['No permission']],
    ['a role renamed', entry('role.renamed', { before: { name: 'Front desk' }, after: { name: 'Reception' } }),
      'Role renamed', ['Name: from Front desk to Reception']],
    ['permissions added and removed', entry('role.permissions_changed', {
      before: { permissions: ['tickets.work', 'tickets.reply'] }, after: { permissions: ['tickets.work', 'roles.manage'] },
    }), 'Permissions of the role changed', ['Added: Manage roles', 'Removed: Reply to requesters']],
    ['the default role', entry('role.made_default', {
      before: { role_id: 'r', role_name: 'Agent' }, after: { role_id: 's', role_name: 'Reception' },
    }), 'Role made the default for new agents', ['Role: from Agent to Reception']],
    ['a role removed', entry('role.removed', { before: { permissions: ['tickets.reply'] } }),
      'Role removed', ['Permissions: Reply to requesters']],
    ['customer access narrowed', entry('agent.customer_access_changed', {
      before: all, after: list('c-1', 'c-2'), customers: [brightfield, oakmont],
    }), 'Customer access changed', ['Customer access: from all customers to Brightfield, Oakmont']],
    ['customers added and taken away', entry('agent.customer_access_changed', {
      before: list('c-1', 'c-3', 'c-4'), after: list('c-1', 'c-2'), customers: [brightfield, oakmont],
    }), 'Customer access changed', ['Added: Oakmont', 'Removed: 2 customers no longer there']],
    ['a customer no longer there', entry('agent.customer_access_changed', {
      before: all, after: list('c-1', 'c-3'), customers: [brightfield],
    }), 'Customer access changed', ['Customer access: from all customers to Brightfield, a customer no longer there']],
    ['the customer access of new agents', entry('new_agents.customer_access_changed', {
      concerns: 'new_agents', concerns_id: null, concerns_name: null,
      before: all, after: { customer_access: { kind: 'none' } },
    }), 'Customer access of new agents changed', ['Customer access: from all customers to no customer']],
    ['an add-on registered', entry('addon.registered', {
      concerns: 'addon', concerns_name: 'watchtower',
      after: {
        url: 'https://watchtower.example.com', events: ['message.received', 'ticket.opened'], scopes: ['tickets:read'],
        enabled: true, token: 'issued', event_secret: 'issued',
      },
    }), 'Add-on registered', ['URL: https://watchtower.example.com', 'Events: message.received, ticket.opened',
      'Scopes: tickets:read', 'New token and event secret issued']],
    ['an add-on that receives and may do nothing', entry('addon.registered', {
      after: { url: 'https://watchtower.example.com', events: [], scopes: [], enabled: true, token: 'issued', event_secret: 'issued' },
    }), 'Add-on registered', ['URL: https://watchtower.example.com', 'New token and event secret issued']],
    ['an add-on switched off', entry('addon.switched_off', { before: { enabled: true }, after: { enabled: false } }),
      'Add-on switched off', []],
    ['another URL', entry('addon.url_changed', {
      before: { url: 'https://one.example.com' }, after: { url: 'https://two.example.com' },
    }), 'URL of the add-on changed', ['URL: from https://one.example.com to https://two.example.com']],
    ['another URL, in what is not kept', entry('addon.url_changed', {
      before: { url: 'https://one.example.com' }, after: { url: 'https://one.example.com' },
    }), 'URL of the add-on changed', ['URL: https://one.example.com', 'The part that changed is not kept in the record']],
    ['a URL in the place of one that could not be read', entry('addon.url_changed', {
      before: { url: null }, after: { url: 'https://one.example.com' },
    }), 'URL of the add-on changed', ['URL: https://one.example.com']],
    ['new secrets', entry('addon.secrets_issued', { after: { token: 'issued', event_secret: 'issued' } }),
      'New token and event secret issued', []],
    ['local sign-in switched off', entry('local_sign_in.switched_off', { before: { on: true }, after: { on: false } }),
      'Local sign-in switched off', []],
    ['sessions the core ended', entry('local_sign_in.sessions_ended', { by_whom: 'core', by_name: null, after: { sessions_ended: 2 } }),
      'Sessions with a local password ended', ['2 sessions']],
    ['a portal session the core ended', entry('portal_email_link.sessions_ended', {
      by_whom: 'core', by_name: null, after: { sessions_ended: 1 },
    }), 'Portal sessions with an e-mail link ended', ['1 session']],
    ['figures per agent turned on', entry('figures_per_agent.turned_on', { before: { on: false }, after: { on: true } }),
      'Figures per agent turned on', []],
    ['a syslog server set up', entry('syslog_server.set_up', {
      after: { host: 'logs.example.com', port: 6514, encrypted: true, authority_fingerprints: ['sha-256:4F:0A'], lowest_severity: 'informational' },
    }), 'Syslog server set up', ['Server: logs.example.com', 'Port: 6514',
      'Connection: encrypted, over TLS', 'Certificate checked against: sha-256:4F:0A', 'Lowest severity sent: Informational']],
    ['a syslog server changed', entry('syslog_server.changed', {
      before: { authority_fingerprints: ['sha-256:4F:0A'], lowest_severity: 'informational' },
      after: { authority_fingerprints: [], lowest_severity: 'warning' },
    }), 'Syslog server changed', ['Certificate checked against: from sha-256:4F:0A to the public authorities',
      'Lowest severity sent: from Informational to Warning']],
    ['a syslog server sent fewer categories', entry('syslog_server.changed', {
      before: { categories: ['security', 'configuration', 'operation'] },
      after: { categories: ['security'], waiting_left_out: { configuration: 12, operation: 1 } },
    }), 'Syslog server changed', ['Categories sent: from Security, Configuration, Operation to Security',
      'Entries that waited and are not sent any more: Configuration 12, Operation 1']],
    ['a syslog server reached without encryption from now on', entry('syslog_server.changed', {
      before: { port: 6514, encrypted: true, authority_fingerprints: ['sha-256:4F:0A'] },
      after: { port: 514, encrypted: false, authority_fingerprints: [] },
    }), 'Syslog server changed', ['Port: from 6514 to 514',
      'Connection: from encrypted, over TLS to without encryption, over TCP']],
    ['a syslog server removed', entry('syslog_server.removed', {
      before: { host: '192.0.2.14', port: 6515, encrypted: true, authority_fingerprints: [], lowest_severity: 'error' },
    }), 'Syslog server removed', ['Server: 192.0.2.14', 'Port: 6515', 'Connection: encrypted, over TLS',
      'Certificate checked against: the public authorities', 'Lowest severity sent: Error']],
    ['a syslog server removed that was not there', entry('syslog_server.removed', {
      before: { host: '192.0.2.14', port: 514, encrypted: false, authority_fingerprints: [], lowest_severity: 'error', confirmed_this_entry: false },
    }), 'Syslog server removed', ['Server: 192.0.2.14', 'Port: 514', 'Connection: without encryption, over TCP',
      'Lowest severity sent: Error', 'That server did not confirm that it received this entry']],
    ['a passage removed from a message with copies', entry('ticket.passage_removed', {
      concerns: 'ticket', concerns_name: '12', after: { message_id: '5b0c', also_on_tickets: [4, 15] },
    }), 'Passage removed', ['From a message', 'Copies were removed on other tickets too: #4, #15']],
    ['a passage removed from a note', entry('ticket.passage_removed', {
      concerns: 'ticket', concerns_name: '12', after: { note_id: '5b0c' },
    }), 'Passage removed', ['From a note']],
  ])('%s', (_, changed, what, details) => {
    expect(kindWords(t, changed)).toBe(what)
    expect(detailWords(t, changed)).toEqual(details)
  })

  it('reads in Italian, with the permissions as the page of the roles names them', () => {
    const changed = entry('role.permissions_changed', { before: { permissions: [] }, after: { permissions: ['roles.manage'] } })
    expect(kindWords(tIt, changed)).toBe('Permessi del ruolo modificati')
    expect(detailWords(tIt, changed)).toEqual(['Aggiunti: Gestire i ruoli'])
  })
})

describe('an entry of an export', () => {
  const [record, statistics] = ['security_record.exported', 'statistics.exported'] as const
  const topic_path = { en: 'Account › Unlock', it: 'Account › Sblocco' }

  it.each<[string, SecurityRecordEntry, string[]]>([
    ['the whole record', entry(record, { after: {} }), ['Every day', 'No filter']],
    ['the record filtered', entry(record, {
      after: {
        from: '2026-11-27', to: '2026-12-26', by_agent_id: 'a', by_name: 'Ada', concerns_id: 'r', concerns_name: 'Reception',
        kind: 'agent.signed_in', category: 'security', severity: 'informational',
      },
    }), ['27 Nov – 26 Dec 2026', 'Who did it: Ada', 'What it concerns: Reception', 'What happened: Signed in',
      'Category: Security', 'Severity: Informational']],
    ['the record from a day, by words', entry(record, {
      after: { from: '2026-11-27', by_whom: 'command_line', concerns: 'unknown_account' },
    }), ['From 27 Nov 2026', 'Who did it: The command line', 'What it concerns: An account no agent has']],
    ['the record until a day, by who is not there', entry(record, {
      after: { to: '2026-12-26', by_agent_id: 'x', concerns_id: 'y' },
    }), ['Until 26 Dec 2026', 'Who did it: not found', 'What it concerns: not found']],
    ['the statistics', entry(statistics, {
      after: { from: '2026-12-01', to: '2026-12-30', customer_access: { kind: 'all' }, hours: 'sla', form: 'csv' },
    }), ['1 – 30 Dec 2026', 'No filter', 'Customer access: all customers', 'SLA hours', 'As a CSV file']],
    ['the statistics of some customers, one of them no longer there', entry(statistics, {
      after: { from: '2026-12-01', to: '2026-12-30', ...list('c-1', 'c-2', 'c-3'), priority: 'high', hours: 'sla', form: 'pdf' },
      customers: [brightfield, oakmont],
    }), ['1 – 30 Dec 2026', 'Priority: High', 'Customer access: Brightfield, Oakmont, a customer no longer there', 'SLA hours', 'As a PDF']],
    ['the statistics of an agent with no customer', entry(statistics, {
      after: { from: '2026-12-01', to: '2026-12-30', ...list(), hours: 'sla', form: 'pdf' },
    }), ['1 – 30 Dec 2026', 'No filter', 'Customer access: no customer', 'SLA hours', 'As a PDF']],
    ['the statistics filtered', entry(statistics, {
      after: {
        from: '2026-12-01', to: '2026-12-30', customer_id: 'c-1', topic_id: 't', topic_path, priority: 'high', origin: 'mail',
        hours: 'clock', for_customer: true, form: 'pdf',
      },
      customers: [brightfield],
    }), ['1 – 30 Dec 2026', 'Customer: Brightfield', 'Topic: Account › Unlock', 'Priority: High', 'Origin: Mail', 'Clock hours',
      'Report for the customer', 'As a PDF']],
    ['the statistics of an agent, of what is not there', entry(statistics, {
      after: { from: '2026-12-01', to: '2026-12-30', customer_id: 'c-9', topic_id: 't', agent_id: 'a', agent_name: 'Bo', hours: 'sla' },
    }), ['1 – 30 Dec 2026', 'Customer: a customer no longer there', 'Topic: not found', 'Agent: Bo', 'SLA hours']],
  ])('%s', (_, said, lines) => {
    // With one plain space on each side of a dash, whichever Intl of this machine puts there, if any.
    expect(exportWords({ t, locale: 'en' }, said).map((line) => line.replace(/\s*–\s*/, ' – '))).toEqual(lines)
    expect(detailWords(t, said)).toEqual([])
  })

  it('names a topic in the language of who reads it', () => {
    const said = entry(statistics, { after: { from: '2026-12-01', to: '2026-12-01', topic_id: 't', topic_path, hours: 'sla' } })
    expect(exportWords({ t: tIt, locale: 'it' }, said)).toContain('Argomento: Account › Sblocco')
  })

  it('has nothing to say of an entry that is no export', () => {
    expect(exportWords({ t, locale: 'en' }, entry('agent.signed_in', { sign_in_method: 'password' }))).toEqual([])
    expect(concernsWords(t, { concerns: 'statistics', concerns_name: null })).toBe('The statistics')
  })
})

it('offers each kind of entry once to filter on', () => {
  const offered = securityRecordKinds.flatMap(({ kinds }) => kinds)
  expect(new Set(offered).size).toBe(offered.length)
  const named = Object.keys(en).filter((key) => key.startsWith('securityRecord.kind.')).map((key) => key.slice('securityRecord.kind.'.length))
  expect([...offered].sort()).toEqual(named.sort())
})

it('says the end of an add-on\'s token where the entry has one', () => {
  const i18n = createI18n({ locale: 'en', catalog: en as Catalog }, () => {})
  const after = { token: 'issued', event_secret: 'issued', token_ends_at: '2027-01-16T18:00:00Z' }
  const end = `End of the token: ${i18n.formatTime(after.token_ends_at)}`
  expect(tokenEndWords(i18n, entry('addon.secrets_issued', { after }))).toEqual([end])
  expect(kindWords(t, entry('addon.token_ended'))).toBe("The add-on's token ended")
  expect(tokenEndWords(i18n, entry('addon.secrets_issued', { after: { token: 'issued' } }))).toEqual([])
  expect(tokenEndWords(i18n, entry('agent.signed_in'))).toEqual([])
})

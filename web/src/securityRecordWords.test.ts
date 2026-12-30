// How an entry of the security record reads: what happened and how, who did it and what it concerns.
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import type { Catalog } from './i18n/catalog'
import en from './i18n/locales/en.json'
import { createI18n, type I18n } from './i18n/translate'
import { byWhomWords, concernsWords, detailWords, kindWords } from './securityRecordWords'

let t: I18n['t']
beforeAll(() => {
  vi.stubGlobal('navigator', { languages: [], language: '' })
  t = createI18n({ locale: 'en', catalog: en as Catalog }, () => {}).t
})
afterAll(() => {
  vi.unstubAllGlobals()
})

describe('an entry of the security record', () => {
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
    expect(detailWords(t, { kind, sign_in_method, refused_for: refused_for && [...refused_for] })).toBe(detail)
  })

  it('says how long the record was kept before and after a change', () => {
    const kind = 'security_record.retention_changed'
    expect(kindWords(t, { kind })).toBe('Retention time changed')
    expect(detailWords(t, { kind, before: { retention_months: 12 }, after: { retention_months: 6 } }))
      .toBe('From 12 to 6 months')
    expect(concernsWords(t, { concerns: 'security_record', concerns_name: null })).toBe('The security record')
  })

  it('names who did it, or says that nobody is known to have', () => {
    expect(byWhomWords(t, { by_whom: 'agent', by_name: 'Ada' })).toBe('Ada')
    expect(byWhomWords(t, { by_whom: 'nobody', by_name: null })).toBe('Nobody known')
    expect(byWhomWords(t, { by_whom: 'command_line', by_name: null })).toBe('The command line')
  })

  it('names what it concerns, or says that no agent has the account', () => {
    expect(concernsWords(t, { concerns: 'agent', concerns_name: 'Ada' })).toBe('Ada')
    expect(concernsWords(t, { concerns: 'unknown_account', concerns_name: null })).toBe('An account no agent has')
  })
})

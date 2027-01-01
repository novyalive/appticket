import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { avatarName, requesterCalled, textGone, ticketTitle } from './anonymised'
import type { Catalog } from './i18n/catalog'
import en from './i18n/locales/en.json'
import itCatalog from './i18n/locales/it.json'
import { createI18n, type I18n } from './i18n/translate'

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

const at = '2026-12-24T12:00:00Z'

describe('what is anonymised', () => {
  it('says so and since which day, in the language of who reads, in the place of what is gone', () => {
    expect(ticketTitle(words, { title: 'Anonymised ticket', anonymised_at: at })).toMatch(/^Ticket anonymised on .*2026$/)
    expect(ticketTitle(inItalian, { title: 'Anonymised ticket', anonymised_at: at })).toBe('Ticket anonimizzato il 24 dic 2026')
    expect(requesterCalled(words, { name: 'Anonymised requester', anonymised_at: at })).toMatch(/^Requester anonymised on .*2026$/)
    expect(requesterCalled(inItalian, { name: 'Anonymised requester', anonymised_at: at })).toBe('Richiedente anonimizzato il 24 dic 2026')
    expect(avatarName(inItalian, { anonymised_at: at }, 'Richiedente anonimizzato il 24 dic 2026')).toBe('Anonimizzato')
    expect(textGone(inItalian, { anonymised_at: at })).toBe('Testo anonimizzato il 24 dic 2026.')
  })

  it('leaves anything else as it is, also what has the same words', () => {
    expect(ticketTitle(words, { title: 'Anonymised ticket', anonymised_at: null })).toBe('Anonymised ticket')
    expect(requesterCalled(words, { name: 'Ada' }, 'ada@brightfield.test')).toBe('Ada')
    expect(requesterCalled(words, { name: null }, 'ada@brightfield.test')).toBe('ada@brightfield.test')
    expect(avatarName(words, {}, 'Ada')).toBe('Ada')
    expect(textGone(words, {})).toBeNull()
  })
})

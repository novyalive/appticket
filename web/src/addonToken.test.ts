// What Administration says of an add-on's token.
import { afterAll, beforeAll, expect, it, vi } from 'vitest'
import { tokenWords } from './addonToken'
import type { AddonState } from './api/client'
import type { Catalog } from './i18n/catalog'
import en from './i18n/locales/en.json'
import itCatalog from './i18n/locales/it.json'
import { createI18n, type I18n } from './i18n/translate'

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

const made = '2026-03-02T09:25:00Z'
const used = '2026-03-02T11:00:00Z'
const end = '2026-12-31T23:00:00Z'
const token = (said: Partial<AddonState['token']>): AddonState['token'] => ({
  made_at: made, made_before_upgrade: false, last_used_at: null, ends_at: null, notice: null, ...said,
})
const time = (at: string, i18n = english) => i18n.formatTime(at)

it('says when it was made and last used', () => {
  expect(tokenWords(english, token({}))).toEqual([`Token made ${time(made)}.`, 'Not used yet.'])
  expect(tokenWords(english, token({ last_used_at: used })))
    .toEqual([`Token made ${time(made)}.`, `Last used ${time(used)}, to the hour.`])
  expect(tokenWords(italian, token({ last_used_at: used })))
    .toEqual([`Token creato il ${time(made, italian)}.`, `Ultimo uso il ${time(used, italian)}, arrotondato all'ora.`])
})

it('says of a token from before the upgrade what its age is counted from', () => {
  const before = { made_before_upgrade: true }
  const age = `Token from before the upgrade of ${time(made)}, which its age is counted from.`
  expect(tokenWords(english, token(before))).toEqual([age, 'Not used since the upgrade.'])
  expect(tokenWords(english, token({ ...before, last_used_at: used })))
    .toEqual([age, `Last used ${time(used)}, to the hour.`])
})

it('says its end once: in its place, unless the notice is of the end', () => {
  const ends = `It ends ${time(end)}.`
  expect(tokenWords(english, token({ ends_at: end }))).toContain(ends)
  expect(tokenWords(english, token({ ends_at: end, notice: 'old' }))).toContain(ends)
  for (const notice of ['ends_soon', 'ended'] as const) {
    expect(tokenWords(english, token({ ends_at: end, notice }))).toHaveLength(2)
  }
})

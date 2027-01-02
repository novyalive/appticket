// What Administration says of an add-on's token.
import { isValidElement, type ReactNode } from 'react'
import { afterAll, beforeAll, expect, it, vi } from 'vitest'
import { newTokenCommand, tokenNotices, tokenWords } from './addonToken'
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

/** The words of what is shown. */
function textOf(node: ReactNode): string {
  if (Array.isArray(node)) return node.map(textOf).join('')
  return isValidElement<{ children?: ReactNode }>(node) ? textOf(node.props.children) : String(node ?? '')
}

it('says when it was made and last used', () => {
  expect(tokenWords(english, token({}))).toEqual([`Token made ${time(made)}.`, 'Not used yet.'])
  expect(tokenWords(english, token({ last_used_at: used })))
    .toEqual([`Token made ${time(made)}.`, `Last used in the hour from ${time(used)}.`])
  expect(tokenWords(italian, token({ last_used_at: used })))
    .toEqual([`Token creato il ${time(made, italian)}.`, `Ultimo uso nell'ora che inizia il ${time(used, italian)}.`])
})

it('says the hour of a use as an hour, also when the token was made later in it', () => {
  const [, lastUsed] = tokenWords(english, token({ last_used_at: '2026-03-02T09:00:00Z' }))
  expect(lastUsed).toBe(`Last used in the hour from ${time('2026-03-02T09:00:00Z')}.`)
})

it('says of a token from before the upgrade what its age is counted from', () => {
  const before = { made_before_upgrade: true }
  const age = `Token from before the upgrade of ${time(made)}, which its age is counted from.`
  expect(tokenWords(english, token(before))).toEqual([age, 'Not used since the upgrade.'])
  expect(tokenWords(english, token({ ...before, last_used_at: used })))
    .toEqual([age, `Last used in the hour from ${time(used)}.`])
})

it('says its end once: in its place, unless the notice is of the end', () => {
  const ends = `It ends ${time(end)}.`
  expect(tokenWords(english, token({ ends_at: end }))).toContain(ends)
  expect(tokenWords(english, token({ ends_at: end, notice: 'old' }))).toContain(ends)
  for (const notice of ['ends_soon', 'ended'] as const) {
    expect(tokenWords(english, token({ ends_at: end, notice }))).toHaveLength(2)
  }
})

it('says in each notice why, and how to replace the token without losing events', () => {
  const command = newTokenCommand('watchtower')
  expect(command).toBe('hd addon new-token watchtower')
  const why = {
    old: ['12 months old', '12 mesi'],
    ends_soon: [`ends ${time(end)}`, `scade il ${time(end, italian)}`],
    ended: [`ended ${time(end)}`, `è scaduto il ${time(end, italian)}`],
  }
  expect(Object.keys(tokenNotices).sort()).toEqual(Object.keys(why).sort())
  for (const notice of ['old', 'ends_soon', 'ended'] as const) {
    for (const [i18n, reason, steps] of [
      [english, why[notice][0], ['off, so that its events wait', command, 'new event secret', 'on again']],
      [italian, why[notice][1], ['isattiva l\'add-on', command, 'nuovo segreto degli eventi', 'riattivalo']],
    ] as const) {
      const values = { time: time(end, i18n), command, code: (inner: ReactNode) => inner }
      const said = textOf(i18n.rich(tokenNotices[notice], values))
      expect(said).toContain(reason)
      const places = steps.map((step) => said.indexOf(step))
      expect(places, said).not.toContain(-1)
      expect(places, said).toEqual([...places].sort((a, b) => a - b))
    }
  }
})

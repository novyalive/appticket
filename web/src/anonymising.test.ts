import { afterEach, describe, expect, it, vi } from 'vitest'
import { canBeAnonymised, isTheName, keepToCheck, keptToCheck, nothingToCheck } from './anonymising'
import type { AnonymisingConcerns, AnonymisingPreview } from './api/client'

const concerns: AnonymisingConcerns = {
  tickets: 2, messages: 9, notes: 1, on_tickets_of_others: [], waiting_in_the_inbox: 1, not_sent: 0,
  titles_that_stay: [], unclear_on: [], unclear_elsewhere: 0,
}
const preview: AnonymisingPreview = {
  name: 'Ada Fenwright', departed_at: '2027-01-02T09:00:00Z', anonymised_at: null, not_closed: [], concerns,
}

describe('the name typed', () => {
  it('is the one shown, but for spaces that do not show', () => {
    expect(isTheName(' Ada  Fenwright\t', 'Ada Fenwright')).toBe(true)
    for (const other of ['', ' ', 'Ada', 'ada fenwright', 'Ada Fenwright.']) expect(isTheName(other, 'Ada Fenwright'), other).toBe(false)
  })
})

describe('a requester', () => {
  it('is anonymised once departed, with every ticket closed', () => {
    expect(canBeAnonymised(preview)).toBe(true)
    expect(canBeAnonymised({ ...preview, departed_at: null })).toBe(false)
    expect(canBeAnonymised({ ...preview, not_closed: [7] })).toBe(false)
  })
})

describe('what is left to check', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('is whatever stays and may say who they are', () => {
    expect(nothingToCheck(concerns)).toBe(true)
    for (const one of [{ on_tickets_of_others: [3] }, { titles_that_stay: [3] }, { unclear_on: [3] }, { unclear_elsewhere: 1 }]) {
      expect(nothingToCheck({ ...concerns, ...one }), JSON.stringify(one)).toBe(false)
    }
  })

  it('is kept in the tab for the agent who anonymised them, and nothing else of it', () => {
    const kept = new Map<string, string>()
    vi.stubGlobal('sessionStorage', {
      getItem: (key: string) => kept.get(key) ?? null,
      setItem: (key: string, value: string) => kept.set(key, value),
    })
    keepToCheck('marta', 'ada', { ...concerns, on_tickets_of_others: [3, 12] })
    expect(keptToCheck('marta', 'ada')).toEqual({ on_tickets_of_others: [3, 12], titles_that_stay: [], unclear_on: [], unclear_elsewhere: 0 })
    expect(keptToCheck('marco', 'ada')).toBeNull()
    expect(keptToCheck('marta', 'bo')).toBeNull()
  })

  it('is not kept where the browser refuses it', () => {
    const refused = () => { throw new Error('refused') }
    vi.stubGlobal('sessionStorage', { getItem: refused, setItem: refused })
    keepToCheck('marta', 'ada', concerns)
    expect(keptToCheck('marta', 'ada')).toBeNull()
  })
})

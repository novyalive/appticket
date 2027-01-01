import { afterEach, describe, expect, it, vi } from 'vitest'
import { afterFailure, bothToCheck, canBeAnonymised, customerCanBeAnonymised, doneSince, forgetToCheck, isTheName, keepToCheck, keptToCheck, nothingToCheck, surelyNotDone } from './anonymising'
import { Refused, Unauthorized, type AnonymisingConcerns, type AnonymisingPreview, type CustomerAnonymisingPreview } from './api/client'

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

  it('is not anonymised twice', () => {
    expect(canBeAnonymised({ ...preview, anonymised_at: '2027-01-02T10:00:00Z' })).toBe(false)
  })
})

describe('a customer', () => {
  const customer: CustomerAnonymisingPreview = {
    name: 'Brightfield', is_help_desk: false, offboarded_at: '2027-01-02T09:00:00Z', anonymising_since: null, anonymised_at: null,
    not_closed: [], nested_in_others: [], sla: null, services: [],
    concerns: { ...concerns, requesters: 3, not_departed: 1, sites: 2, assets: 4, domains: 1, external_references: 1, moved_to_others: [] },
  }

  it('is anonymised once offboarded, with every ticket closed and no name of it in those of another', () => {
    expect(customerCanBeAnonymised(customer)).toBe(true)
    for (const missing of [{ offboarded_at: null }, { not_closed: [7] }, { nested_in_others: ['Brightfield HQ'] }, { is_help_desk: true }]) {
      expect(customerCanBeAnonymised({ ...customer, ...missing }), JSON.stringify(missing)).toBe(false)
    }
  })

  it('cannot be stopped nor asked for again from when it begins', () => {
    const begun = { ...customer, anonymising_since: '2027-01-02T10:00:00Z' }
    expect(doneSince(customer)).toBeNull()
    expect(doneSince(begun)).toBe('2027-01-02T10:00:00Z')
    expect(customerCanBeAnonymised(begun)).toBe(false)
  })
})

describe('a confirmation that failed', () => {
  it('surely did nothing only when the core refused it for what they are', () => {
    for (const refused of [new Refused(409, 'Changed', 'anonymising_changed'), new Refused(409, 'Wrong name'), new Refused(404, 'Not found')]) {
      expect(surelyNotDone(refused), refused.message).toBe(true)
    }
    const others = [
      new Refused(409, 'Already', 'already_anonymised'), new Refused(403, 'Not allowed'), new Refused(502, 'Bad gateway'),
      new Unauthorized(), new TypeError('Failed to fetch'),
    ]
    for (const other of others) expect(surelyNotDone(other), String(other)).toBe(false)
  })
})

describe('after a failure', () => {
  const lost = new TypeError('Failed to fetch')
  const changed = { ...preview, concerns: { ...concerns, notes: 2 } }

  it('the agent goes on from the name when what they read is still so', () => {
    expect(afterFailure(lost, preview, structuredClone(preview))).toEqual({ again: false, error: lost })
  })

  it('the agent starts again when what they read is no longer so, and is told', () => {
    for (const now of [changed, { ...preview, not_closed: [7] }, { ...preview, name: 'Ada Renshaw' }]) {
      for (const error of [lost, new Refused(502, 'Bad gateway')]) {
        const after = afterFailure(error, preview, now)
        expect(after.again).toBe(true)
        expect(after.error).toMatchObject({ code: 'anonymising_changed' })
      }
    }
  })

  it('the agent starts again when the core refused, with its reason', () => {
    for (const refused of [new Refused(409, 'Wrong name'), new Refused(403, 'Not allowed')]) {
      for (const now of [preview, changed]) expect(afterFailure(refused, preview, now)).toEqual({ again: true, error: refused })
    }
  })
})

describe('what is left to check', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('is whatever stays and may say who they are', () => {
    expect(nothingToCheck(concerns)).toBe(true)
    for (const one of [{ on_tickets_of_others: [3] }, { titles_that_stay: [3] }, { unclear_on: [3] }, { unclear_elsewhere: 1 }, { moved_to_others: [3] }]) {
      expect(nothingToCheck({ ...concerns, ...one }), JSON.stringify(one)).toBe(false)
    }
  })

  it('joins two lists, without losing or repeating a ticket', () => {
    const one = { on_tickets_of_others: [3, 12], titles_that_stay: [], unclear_on: [9], unclear_elsewhere: 2, moved_to_others: [5] }
    const other = { on_tickets_of_others: [4, 12], titles_that_stay: [7], unclear_on: [], unclear_elsewhere: 1 }
    const both = { on_tickets_of_others: [3, 4, 12], titles_that_stay: [7], unclear_on: [9], unclear_elsewhere: 2, moved_to_others: [5] }
    expect(bothToCheck(one, other)).toEqual(both)
    expect(bothToCheck(other, one)).toEqual(both)
  })

  function storage() {
    const kept = new Map<string, string>()
    vi.stubGlobal('sessionStorage', {
      getItem: (key: string) => kept.get(key) ?? null,
      setItem: (key: string, value: string) => kept.set(key, value),
      removeItem: (key: string) => kept.delete(key),
    })
  }

  it('is never replaced by less, and is forgotten when they were not anonymised', () => {
    storage()
    const first = { ...concerns, on_tickets_of_others: [3, 12], unclear_elsewhere: 1 }
    const all = { on_tickets_of_others: [3, 12], titles_that_stay: [], unclear_on: [], unclear_elsewhere: 1, moved_to_others: [], known: false }
    expect(keepToCheck('marta', 'ada', first)).toEqual(all)
    expect(keepToCheck('marta', 'ada', concerns)).toEqual(all)
    expect(keptToCheck('marta', 'ada')).toEqual(all)
    forgetToCheck('marco', 'ada')
    expect(keptToCheck('marta', 'ada')).toEqual(all)
    forgetToCheck('marta', 'ada')
    expect(keptToCheck('marta', 'ada')).toBeNull()
  })

  it('remembers whether the agent was told that they did it', () => {
    storage()
    keepToCheck('marta', 'ada', concerns)
    expect(keptToCheck('marta', 'ada')?.known).toBe(false)
    keepToCheck('marta', 'ada', concerns, true)
    expect(keptToCheck('marta', 'ada')?.known).toBe(true)
    expect(keepToCheck('marta', 'ada', concerns).known).toBe(true)
  })

  it('is kept in the tab for the agent who anonymised them, and nothing else of it', () => {
    storage()
    keepToCheck('marta', 'ada', { ...concerns, on_tickets_of_others: [3, 12] })
    expect(keptToCheck('marta', 'ada')).toEqual({ on_tickets_of_others: [3, 12], titles_that_stay: [], unclear_on: [], unclear_elsewhere: 0, moved_to_others: [], known: false })
    expect(keptToCheck('marco', 'ada')).toBeNull()
    expect(keptToCheck('marta', 'bo')).toBeNull()
  })

  it('is not kept where the browser refuses it', () => {
    const refused = () => { throw new Error('refused') }
    vi.stubGlobal('sessionStorage', { getItem: refused, setItem: refused, removeItem: refused })
    expect(keepToCheck('marta', 'ada', { ...concerns, unclear_on: [3] }).unclear_on).toEqual([3])
    forgetToCheck('marta', 'ada')
    expect(keptToCheck('marta', 'ada')).toBeNull()
  })
})

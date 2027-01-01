// What Administration says of the personal data kept: the time a field holds, what is not anonymised by itself, and
// how much room the originals of e-mails take.
import { describe, expect, it } from 'vitest'
import { anonymisingReminders, limits, roomWords, timeIn } from './personalDataWords'

const kept = ({ due = false, on = true, waits = false, discardedOn = true, discardedWaits = false }) => ({
  upgrade_step_due: due,
  retention: { on, months: 12, waits_to_be_confirmed: waits },
  discarded_messages: { on: discardedOn, days: 30, waits_to_be_confirmed: discardedWaits },
})

describe('the time a field holds', () => {
  it.each([
    ['1', 1], ['30', 30], ['365', 365], ['0', null], ['366', null], ['', null], ['1.5', null], ['1e1', null], ['-3', null], [' 3', null],
  ])('of %j is %j days', (field, time) => {
    expect(timeIn(field, limits.days)).toBe(time)
  })
})

describe('what is not anonymised by itself', () => {
  it('is nothing to say of while both are on', () => {
    expect(anonymisingReminders(kept({}))).toEqual([])
  })

  it('is each that is off, or waits to be confirmed', () => {
    expect(anonymisingReminders(kept({ discardedOn: false }))).toEqual(['admin.discardedOff'])
    expect(anonymisingReminders(kept({ on: false, discardedWaits: true }))).toEqual(['admin.anonymisingOff', 'admin.discardedWaits'])
    expect(anonymisingReminders(kept({ waits: true }))).toEqual(['admin.anonymisingWaits'])
  })

  it('is everything until the guided step is done, whatever the two say', () => {
    expect(anonymisingReminders(kept({ due: true }))).toEqual(['admin.upgradeStepDue'])
    expect(anonymisingReminders(kept({ due: true, on: false, discardedOn: false }))).toEqual(['admin.upgradeStepDue'])
  })
})

it('says how much room the originals take in the language of the agent', () => {
  expect(roomWords(0, { locale: 'en' })).toBe('0 B')
  expect(roomWords(1.5 * 1024 ** 3, { locale: 'en' })).toBe('1.5 GiB')
  expect(roomWords(1.5 * 1024 ** 3, { locale: 'it' })).toBe('1,5 GiB')
})

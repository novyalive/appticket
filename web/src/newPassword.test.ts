import { describe, expect, it } from 'vitest'
import { invalidPassword } from './newPassword'

describe('a new password', () => {
  it.each([
    ['eleven char', 'eleven char', 'short'],
    ['twelve chars', 'twelve chars', null],
    ['twelve chars', 'twelve Chars', 'mismatch'],
    ['twelve chars', 'twelve chars ', 'mismatch'],
    // Ten characters, whatever their length in the page's own count.
    ['🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑', '🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑', 'short'],
  ] as const)('%s, repeated as %s: %s', (next, repeat, expected) => {
    expect(invalidPassword(next, repeat)).toBe(expected)
  })
})

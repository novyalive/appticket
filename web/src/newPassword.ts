// A new password as it is typed, twice: what the page can say before asking the core, whose the rest of the
// rule is to judge.

/** The shortest password the core accepts. */
export const minPasswordLength = 12

/** What is wrong with a new password before asking the core; null when nothing is. */
export type InvalidPassword = 'short' | 'mismatch' | null

export function invalidPassword(next: string, repeat: string): InvalidPassword {
  // In characters, as the core counts them.
  if ([...next].length < minPasswordLength) return 'short'
  return next === repeat ? null : 'mismatch'
}

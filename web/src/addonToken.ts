// An add-on's token as Administration tells of it: when it was made and last used, its end, and why it asks for a
// new one.
import type { AddonState } from './api/client'
import type { Key } from './i18n/catalog'
import type { I18n } from './i18n/translate'

type Token = AddonState['token']

/** How old it is, when it was last used and, unless the notice below it says it, when it ends: a sentence each. */
export function tokenWords({ t, formatTime }: Pick<I18n, 't' | 'formatTime'>, token: Token): string[] {
  const { made_at, made_before_upgrade, last_used_at, ends_at, notice } = token
  const words = [t(made_before_upgrade ? 'addons.token.madeBefore' : 'addons.token.made', { time: formatTime(made_at) })]
  words.push(last_used_at ? t('addons.token.lastUsed', { time: formatTime(last_used_at) })
    : t(made_before_upgrade ? 'addons.token.unusedSince' : 'addons.token.unused'))
  if (ends_at && (!notice || notice === 'old')) words.push(t('addons.token.ends', { time: formatTime(ends_at) }))
  return words
}

/** What is shown of each notice. */
export const tokenNotices = {
  old: 'addons.token.old',
  ends_soon: 'addons.token.endsSoon',
  ended: 'addons.token.ended',
} as const satisfies Record<NonNullable<Token['notice']>, Key>

/** What makes the add-on called `name` a new token, as it is typed on the server. */
export const newTokenCommand = (name: string) => `hd addon new-token ${name}`

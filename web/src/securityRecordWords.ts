// How an entry of the security record reads in Administration.
import type { SecurityRecordEntry } from './api/client'
import type { I18n } from './i18n/translate'

type T = I18n['t']

/** What happened. */
export const kindWords = (t: T, { kind }: Pick<SecurityRecordEntry, 'kind'>): string =>
  t(`securityRecord.kind.${kind}`)

/**
 * What stands under it: for which limits attempts began to be refused, or how the sign-in was made or
 * tried; nothing for a sign-out.
 */
export function detailWords(
  t: T,
  { refused_for, sign_in_method }: Pick<SecurityRecordEntry, 'refused_for' | 'sign_in_method'>,
): string | null {
  if (refused_for?.length) {
    const limit = refused_for.length > 1 ? 'both' : refused_for[0]
    return t(`securityRecord.refusedFor.${limit}`)
  }
  return sign_in_method ? t(`securityRecord.method.${sign_in_method}`) : null
}

/** Who did it: an agent by the name they had, or whoever was no agent. */
export const byWhomWords = (t: T, { by_whom, by_name }: Pick<SecurityRecordEntry, 'by_whom' | 'by_name'>): string =>
  by_name ?? t(`securityRecord.by.${by_whom}`)

/** What it concerns, by the name it had; an account that no agent has is only said to be one. */
export const concernsWords = (
  t: T,
  { concerns, concerns_name }: Pick<SecurityRecordEntry, 'concerns' | 'concerns_name'>,
): string => concerns_name ?? t(`securityRecord.about.${concerns}`)

// How an entry of the security record reads in Administration.
import type { SecurityRecordEntry } from './api/client'
import type { I18n } from './i18n/translate'

type T = I18n['t']

/** What happened. */
export const kindWords = (t: T, { kind }: Pick<SecurityRecordEntry, 'kind'>): string =>
  t(`securityRecord.kind.${kind}`)

/**
 * What stands under it: for which limits attempts began to be refused, how the sign-in was made or
 * tried, or the retention time before and after; nothing for a sign-out.
 */
export function detailWords(
  t: T,
  { kind, refused_for, sign_in_method, before, after }:
    Pick<SecurityRecordEntry, 'kind' | 'refused_for' | 'sign_in_method' | 'before' | 'after'>,
): string | null {
  if (kind === 'security_record.retention_changed') {
    return t('securityRecord.retention.changed', {
      before: String(before?.retention_months), after: String(after?.retention_months),
    })
  }
  if (refused_for?.length) {
    const limit = refused_for.length > 1 ? 'both' : refused_for[0]
    return t(`securityRecord.refusedFor.${limit}`)
  }
  return sign_in_method ? t(`securityRecord.method.${sign_in_method}`) : null
}

/** Who did it: an agent by the name they had, or whoever was no agent. */
export const byWhomWords = (t: T, { by_whom, by_name }: Pick<SecurityRecordEntry, 'by_whom' | 'by_name'>): string =>
  by_name ?? t(`securityRecord.by.${by_whom}`)

/** What it concerns, by the name it had; an account that no agent has, and the record, are only said to be so. */
export const concernsWords = (
  t: T,
  { concerns, concerns_name }: Pick<SecurityRecordEntry, 'concerns' | 'concerns_name'>,
): string => concerns_name ?? t(`securityRecord.about.${concerns}`)

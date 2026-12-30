// How an entry of the security record reads in Administration.
import type { SecurityRecordEntry } from './api/client'
import type { I18n } from './i18n/translate'
import type { components } from './api/schema'

type T = I18n['t']
type Permission = components['schemas']['Permission']

/** What happened. */
export const kindWords = (t: T, { kind }: Pick<SecurityRecordEntry, 'kind'>): string =>
  t(`securityRecord.kind.${kind}`)

/** The values that an entry of a change holds, by the names the core gives them. */
interface Values {
  name?: string
  email?: string
  role_name?: string
  permissions?: Permission[]
  customer_access?: { kind: 'all' | 'none' } | { kind: 'list'; customer_ids: string[] }
  has_local_password?: boolean
  identity_providers?: string[]
}

type Detailed = Pick<SecurityRecordEntry,
  'kind' | 'by_whom' | 'refused_for' | 'sign_in_method' | 'before' | 'after' | 'customers'>

/**
 * What stands under it, a line each: for which limits attempts began to be refused, or how the
 * sign-in was made or tried; for a change, what it was before and after. Nothing for what its kind
 * says whole.
 */
export function detailWords(t: T, entry: Detailed): string[] {
  const { refused_for, sign_in_method } = entry
  if (refused_for?.length) {
    const limit = refused_for.length > 1 ? 'both' : refused_for[0]
    return [t(`securityRecord.refusedFor.${limit}`)]
  }
  if (sign_in_method) return [t(`securityRecord.method.${sign_in_method}`)]
  if (entry.kind === 'security_record.retention_changed') {
    const months = (values: SecurityRecordEntry['before']) => String(values?.retention_months)
    return [t('securityRecord.retention.changed', { before: months(entry.before), after: months(entry.after) })]
  }
  return changeWords(t, entry)
}

function changeWords(t: T, { kind, by_whom, before, after, customers }: Detailed): string[] {
  const old = (before ?? {}) as Values
  const now = (after ?? {}) as Values
  const lines: string[] = []
  /** The value called `what`, from what it was to what it is, or as it is when it was not there. */
  const value = (what: string, was: string | undefined, is: string | undefined) => {
    if (was !== undefined && is !== undefined) {
      lines.push(t('securityRecord.value.changed', { what, before: was, after: is }))
    } else if (was !== undefined || is !== undefined) {
      lines.push(t('securityRecord.value.whole', { what, value: was ?? is ?? '' }))
    }
  }
  /** What a list gained and lost: said apart, so that nobody compares two long ones by eye. */
  const gainedAndLost = <Item>(was: Item[], is: Item[], words: (items: Item[]) => string) => {
    const gained = is.filter((item) => !was.includes(item))
    const lost = was.filter((item) => !is.includes(item))
    if (gained.length) lines.push(t('securityRecord.value.added', { values: words(gained) }))
    if (lost.length) lines.push(t('securityRecord.value.removed', { values: words(lost) }))
  }

  value(t('agents.name'), old.name, now.name)
  value(t('agents.email'), old.email, now.email)
  value(t('agents.role'), old.role_name, now.role_name)

  const permissions = (held: Permission[]) =>
    held.map((permission) => t(`permission.${permission}`)).join(', ')
  if (old.permissions && now.permissions) {
    gainedAndLost(old.permissions, now.permissions, permissions)
  } else {
    const held = old.permissions ?? now.permissions
    if (held?.length === 0) lines.push(t('securityRecord.noPermission'))
    else if (held) value(t('securityRecord.permissions'), undefined, permissions(held))
  }

  const [was, is] = [old.customer_access, now.customer_access]
  if (was?.kind === 'list' && is?.kind === 'list') {
    gainedAndLost(was.customer_ids, is.customer_ids, (ids) => customerWords(t, ids, customers))
  } else {
    const access = (given: Values['customer_access']) => given && (
      given.kind === 'all' ? t('securityRecord.allCustomers')
        : customerWords(t, given.kind === 'list' ? given.customer_ids : [], customers)
    )
    value(t('agents.customerAccess'), access(was), access(is))
  }

  if (kind === 'agent.added') {
    lines.push(t(now.has_local_password ? 'securityRecord.method.password' : 'securityRecord.withoutPassword'))
  } else if (kind === 'agent.password_reset' && !old.has_local_password) {
    lines.push(t('securityRecord.firstPassword'))
  }

  if (old.identity_providers && now.identity_providers) {
    const [linkedBefore, linkedNow] = [old.identity_providers, now.identity_providers]
    const changed = [
      ...linkedNow.filter((provider) => !linkedBefore.includes(provider)),
      ...linkedBefore.filter((provider) => !linkedNow.includes(provider)),
    ]
    value(t('agents.signIn.identityProvider'), undefined, changed.join(', '))
  }
  // The core changes an agent by itself only as they sign in through the identity provider.
  if (by_whom === 'core' && kind.startsWith('agent.')) lines.push(t('securityRecord.atSignIn'))
  return lines
}

/** The customers `ids` by the names they have now, those no longer there by how many they are. */
function customerWords(t: T, ids: string[], customers: SecurityRecordEntry['customers']): string {
  const names = customers.filter((customer) => ids.includes(customer.id)).map((customer) => customer.name)
  const gone = ids.length - names.length
  if (gone > 0) names.push(t('securityRecord.customersGone', { count: gone }))
  return names.length ? names.join(', ') : t('securityRecord.noCustomer')
}

/** Who did it: an agent by the name they had, or whoever was no agent. */
export const byWhomWords = (t: T, { by_whom, by_name }: Pick<SecurityRecordEntry, 'by_whom' | 'by_name'>): string =>
  by_name ?? t(`securityRecord.by.${by_whom}`)

/** What it concerns, by the name it had; an account that no agent has, and the record, are only said to be so. */
export const concernsWords = (
  t: T,
  { concerns, concerns_name }: Pick<SecurityRecordEntry, 'concerns' | 'concerns_name'>,
): string => concerns_name ?? t(`securityRecord.about.${concerns}`)

// Why the core did not do what an agent asked for with their current password.
import { Refused } from './api/client'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'

/**
 * In the agent's language where the status says it: 403 for a wrong current password, which is the one
 * refusal of that status without a code; 429 for too many failed sign-ins, which wrong ones count as.
 */
export function CurrentPasswordProblem({ error }: { error: unknown }) {
  const { t } = useI18n()
  if (error instanceof Refused && error.status === 403 && error.code === null) {
    return <p className="error" role="alert">{t('account.wrongCurrent')}</p>
  }
  if (error instanceof Refused && error.status === 429) {
    return (
      <p className="error" role="alert">
        {error.retryAfter === null
          ? t('signIn.tooManyFailures')
          : t('account.tooManyFailures', { count: Math.ceil(error.retryAfter / 60) })}
      </p>
    )
  }
  return <Problem error={error} />
}

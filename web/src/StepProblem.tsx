// Why the core did not take what a step of a sign-in under way gave it.
import { Refused } from './api/client'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'

/** 429 after too many tries says how long to wait. */
export function StepProblem({ error }: { error: unknown }) {
  const { t } = useI18n()
  if (error instanceof Refused && error.status === 429 && error.retryAfter !== null) {
    return <p className="error" role="alert">{t('signIn.choose.tooManyTries', { count: Math.ceil(error.retryAfter / 60) })}</p>
  }
  return <Problem error={error} />
}

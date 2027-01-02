// That the codes of the agent's app cannot be checked, as the installation has not their key.
import { useI18n } from './i18n/context'

/** `left`: the recovery codes of the agent, the only way in with the password meanwhile. */
export function NoAppCodes({ left }: { left: number }) {
  const { t } = useI18n()
  return <p className="warning">{t(left > 0 ? 'twoStep.keyNotWorkingOn' : 'twoStep.keyNotWorkingNoneLeft')}</p>
}

// The two days that a page is narrowed to, in its row of filters.
import { useId, useState } from 'react'
import { CompactDate } from './CompactDate'
import { useI18n } from './i18n/context'
import { beingTyped } from './statisticsWords'

/** The first and the last day of a period: asked for once the two make one, and why they do not. */
export function PeriodDays({ from, to, problemOf, onChange }: {
  from: string
  to: string
  /** Why the core would refuse the two days, if it would. */
  problemOf: (days: { from: string; to: string }) => 'order' | 'length' | 'years' | null
  onChange: (days: { from: string; to: string }) => void
}) {
  const { t } = useI18n()
  const [days, setDays] = useState({ from, to })
  const [asked, setAsked] = useState({ from, to })
  if (asked.from !== from || asked.to !== to) {
    // The address changed: show what it asks for.
    setAsked({ from, to })
    setDays({ from, to })
  }
  const problemId = useId()
  // Nothing is said against a day while it is typed; one the address asks for is as it is.
  const typing = (days.from !== from && beingTyped(days.from)) || (days.to !== to && beingTyped(days.to))
  const problem = typing ? null : problemOf(days)
  const change = (part: Partial<typeof days>) => {
    const next = { ...days, ...part }
    setDays(next)
    if (problemOf(next) === null) onChange(next)
  }
  return (
    <>
      <CompactDate label={t('statistics.from')} value={days.from} invalid={problem !== null}
        describedBy={problem ? problemId : undefined} onChange={(from) => change({ from })} />
      <CompactDate label={t('statistics.to')} value={days.to} invalid={problem !== null}
        describedBy={problem ? problemId : undefined} onChange={(to) => change({ to })} />
      {problem && <p id={problemId} className="error" role="alert">{t(`statistics.periodProblem.${problem}`)}</p>}
    </>
  )
}

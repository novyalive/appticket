// How long what is kept of people is kept: whether closed tickets and departed requesters are anonymised by
// themselves and after how long, for who manages personal data. As it cannot be undone, turning it on and a
// shorter time say first how many it concerns, and are sent with those numbers and with how it is set as shown,
// so that the core refuses them when any of it is otherwise meanwhile.
import { useCallback, useRef, useState } from 'react'
import {
  getPersonalDataConcerned, getPersonalDataRetention, setPersonalDataRetention, type PersonalDataConcerned,
} from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'
import { RetentionMonths } from './RetentionMonths'
import { adminHref, defaultFilters, ticketsHref } from './route'
import { SwitchWithNotice } from './SwitchWithNotice'
import { useLoad } from './useAction'

/** The limits, in months, that the core and its database hold. */
const limits = { shortest: 1, longest: 120 }

const neverClosed = ticketsHref({ ...defaultFilters, states: ['resolved'], pastRetention: true })

export function AdminPersonalData({ onSignedOut }: { onSignedOut: () => void }) {
  const { t, rich, formatNumber } = useI18n()
  const kept = useLoad(getPersonalDataRetention, onSignedOut)
  // The numbers the notice shows, which turning it on is sent with: null until they are read, as they are again once
  // they were refused.
  const [shown, setShown] = useState<PersonalDataConcerned | null>(null)
  const [refusals, setRefusals] = useState(0)

  if (!kept.data) {
    return (
      <Card title={t('personalData.title')}>
        <Problem error={kept.error} />
        <p className="muted loading-line" role="status">{kept.error === null ? t('personalData.loading') : ''}</p>
      </Card>
    )
  }
  const { retention: { on, months, waits_to_be_confirmed: waits }, resolved_past_retention: neverClosedCount } = kept.data
  const monthsWords = (count: number) => t('securityRecord.retention.months', { count })
  const numbers = ({ tickets, requesters }: PersonalDataConcerned) => ({
    tickets: t('personalData.tickets', { count: tickets }), requesters: t('personalData.requesters', { count: requesters }),
  })

  // What the agent confirms: the numbers they read, and the switch and the time they read them with.
  const asShown = (concerned: PersonalDataConcerned | null) => concerned && { on, months, ...concerned }

  async function switchTo(to: boolean) {
    try {
      await setPersonalDataRetention(to ? { on: true, confirmed: asShown(shown) } : { on: false })
    } catch (refused) {
      setRefusals((times) => times + 1)
      throw refused
    }
  }

  async function saveMonths(wanted: number) {
    let confirmed: PersonalDataConcerned | null = null
    if (wanted < months) {
      confirmed = await getPersonalDataConcerned(wanted)
      const words = { months: monthsWords(wanted), ...numbers(confirmed) }
      if (!window.confirm(t(on ? 'personalData.confirmShorter' : 'personalData.confirmShorterOff', words))) return false
    }
    await setPersonalDataRetention({ months: wanted, confirmed: asShown(confirmed) })
    return true
  }

  return (
    <Card title={t('personalData.title')} line={t('personalData.line')}>
      <Problem error={kept.error} />
      <SwitchWithNotice on={on} unconfirmed={waits} ready={shown !== null} since={null} maySwitch switchTo={switchTo} reload={kept.reload} onSignedOut={onSignedOut}
        noticeAlso={(
          <ConcernedNow key={refusals} months={months} onSignedOut={onSignedOut} onRead={setShown}
            words={(concerned) => t('personalData.noticeNow', numbers(concerned))} />
        )}
        words={{
          state: t(waits ? 'personalData.waits' : on ? 'personalData.on' : 'personalData.off'),
          meaning: waits ? t('personalData.whileWaiting') : on ? t('personalData.whileOn', { months: monthsWords(months) }) : t('personalData.whileOff'),
          turnOn: t('personalData.turnOn'),
          turnOff: t('personalData.turnOff'),
          notice: t('personalData.notice'),
          noticeParts: [t('personalData.noticeWhat', { months: monthsWords(months) }), t('personalData.noticeForGood')],
          confirm: t('personalData.confirm'),
          confirmOff: t('personalData.confirmOff'),
          turnedOn: t('personalData.turnedOn'),
          turnedOff: t('personalData.turnedOff'),
        }} />
      <div>
        <RetentionMonths now={months} {...limits} sentence={(field) => rich('personalData.field', { months: field })}
          label={t('personalData.months')} saveLabel={t('personalData.save')} saved={t('personalData.saved')}
          save={saveMonths} reload={kept.reload} onSignedOut={onSignedOut} />
      </div>
      <p className="hint">
        {t('personalData.hint', { shortest: formatNumber(limits.shortest), longest: formatNumber(limits.longest) })}
      </p>
      <p>
        {neverClosedCount === 0 ? t('personalData.neverClosedNone') : (
          <>{t('personalData.neverClosed', { count: neverClosedCount })} <a href={neverClosed}>{t('personalData.neverClosedList')}</a></>
        )}
      </p>
    </Card>
  )
}

/** What turning it on concerns now, which `onRead` is given: null until it is read. */
function ConcernedNow({ months, words, onRead, onSignedOut }: {
  months: number
  words: (concerned: PersonalDataConcerned) => string
  onRead: (concerned: PersonalDataConcerned | null) => void
  onSignedOut: () => void
}) {
  const { t } = useI18n()
  const given = useRef(onRead)
  const load = useCallback(async () => {
    given.current(null)
    const concerned = await getPersonalDataConcerned(months)
    given.current(concerned)
    return concerned
  }, [months])
  const { data, error } = useLoad(load, onSignedOut)
  return (
    <>
      <Problem error={error} />
      <p role="status">{data ? <strong>{words(data)}</strong> : error === null && t('personalData.counting')}</p>
    </>
  )
}

/** While nothing is anonymised by itself, says so on the other pages of the administration. */
export function NothingAnonymised({ onSignedOut }: { onSignedOut: () => void }) {
  const { t } = useI18n()
  const { data } = useLoad(getPersonalDataRetention, onSignedOut)
  const { on, waits_to_be_confirmed: waits } = data?.retention ?? { on: true, waits_to_be_confirmed: false }
  if (on && !waits) return null
  return (
    <p className="notice">
      {t(waits ? 'admin.anonymisingWaits' : 'admin.anonymisingOff')} <a href={adminHref('personal-data')}>{t('admin.personalData')}</a>
    </p>
  )
}

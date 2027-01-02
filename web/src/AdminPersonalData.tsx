// How long what is kept of people is kept: whether closed tickets, departed requesters and discarded messages are
// anonymised by themselves, and after how long, for who manages personal data. In an installation that was upgraded
// it is chosen first in the guided step (UpgradeStep.tsx). As it cannot be undone, turning one on and a shorter time
// say first how many it concerns, and are sent with those numbers and with how it is set as shown, so that the core
// refuses them when any of it is otherwise meanwhile.
import { useCallback, useEffect, useRef, useState, type ReactNode, type Ref } from 'react'
import {
  getDiscardedMessagesConcerned, getPersonalDataConcerned, getPersonalDataRetention, setDiscardedMessagesRetention,
  setPersonalDataRetention, type PersonalDataKept,
} from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { NumberSettingField } from './NumberSettingField'
import { anonymisingReminders, limits, useRetentionWords } from './personalDataWords'
import { Problem } from './Problem'
import { adminHref, defaultFilters, ticketsHref } from './route'
import { SwitchWithNotice, type SwitchWords } from './SwitchWithNotice'
import { UpgradeStep } from './UpgradeStep'
import { useLoad } from './useAction'
import { usePoll } from './usePoll'

const neverClosed = ticketsHref({ ...defaultFilters, states: ['resolved'], pastRetention: true })

export function AdminPersonalData({ onSignedOut }: { onSignedOut: () => void }) {
  const { t } = useI18n()
  const kept = useLoad(getPersonalDataRetention, onSignedOut)
  const due = kept.data?.upgrade_step_due
  // Once the guided step is done the page is another one, and the keyboard goes on from its beginning.
  const first = useRef<HTMLElement>(null)
  const wasDue = useRef(false)
  useEffect(() => {
    if (wasDue.current && due === false) first.current?.focus()
    wasDue.current = due === true
  }, [due])

  if (!kept.data) {
    return (
      <Card title={t('admin.personalData')}>
        <Problem error={kept.error} />
        <p className="muted loading-line" role="status">{kept.error === null ? t('personalData.loading') : ''}</p>
      </Card>
    )
  }
  const parts = { kept: kept.data, reload: kept.reload, onSignedOut }
  if (due) return <><Problem error={kept.error} /><UpgradeStep {...parts} /></>
  return (
    <>
      <Problem error={kept.error} />
      <Originals {...parts} />
      <TicketsAndRequesters {...parts} ref={first} />
      <DiscardedMessages {...parts} />
    </>
  )
}

interface PartProps {
  kept: PersonalDataKept
  reload: (ownRefresh?: true) => Promise<void>
  onSignedOut: () => void
}

/** What the guided step began: how many originals are still to be removed, and then when that was done. */
function Originals({ kept: { originals_left: left, originals_removed_at: removedAt }, reload }: PartProps) {
  const { t, formatTime } = useI18n()
  return (
    <>
      {left > 0 && (
        <p className="notice">
          <Again reload={reload} />
          {t('originals.left', { count: left })}
        </p>
      )}
      {/* Said aloud once it is done, and not at each of the numbers before. */}
      <div role="status">{left === 0 && removedAt && <p className="notice">{t('originals.removed', { at: formatTime(removedAt) })}</p>}</div>
    </>
  )
}

/** Reads the page again while it is shown. */
function Again({ reload }: Pick<PartProps, 'reload'>) {
  usePoll(() => reload(true))
  return null
}

function TicketsAndRequesters({ kept, ref, ...rest }: PartProps & { ref: Ref<HTMLElement> }) {
  const { t, rich, formatNumber } = useI18n()
  const { months: inMonths, ticketsAndRequesters: numbers } = useRetentionWords()
  const { retention: { on, months, waits_to_be_confirmed: waits }, resolved_past_retention: neverClosedCount } = kept
  return (
    <Card title={t('personalData.title')} line={t('personalData.line')} ref={ref}>
      <ByItself on={on} time={months} waits={waits} limits={limits.months} {...rest}
        count={getPersonalDataConcerned}
        change={({ on: to, time, confirmed }) => setPersonalDataRetention({
          on: to, months: time, confirmed: confirmed && { on, months, ...confirmed },
        })}
        noticeNow={(concerned) => t('personalData.noticeNow', numbers(concerned))} counting={t('personalData.counting')}
        confirmShorter={(wanted, concerned) =>
          t(on ? 'personalData.confirmShorter' : 'personalData.confirmShorterOff', { months: inMonths(wanted), ...numbers(concerned) })}
        field={(field) => rich('personalData.field', { months: field })}
        fieldWords={{ label: t('personalData.months'), saveLabel: t('personalData.save'), saved: t('personalData.saved') }}
        words={{
          state: t(waits ? 'personalData.waits' : on ? 'personalData.on' : 'personalData.off'),
          meaning: waits ? t('personalData.whileWaiting') : on ? t('personalData.whileOn', { months: inMonths(months) }) : t('personalData.whileOff'),
          turnOn: t('personalData.turnOn'),
          turnOff: t('personalData.turnOff'),
          notice: t('personalData.notice'),
          noticeParts: [t('personalData.noticeWhat', { months: inMonths(months) }), t('personalData.noticeForGood')],
          confirm: t('personalData.confirm'),
          confirmOff: t('personalData.confirmOff'),
          turnedOn: t('personalData.turnedOn'),
          turnedOff: t('personalData.turnedOff'),
        }} />
      <p className="hint">
        {t('personalData.hint', { shortest: formatNumber(limits.months.shortest), longest: formatNumber(limits.months.longest) })}
      </p>
      <p>
        {neverClosedCount === 0 ? t('personalData.neverClosedNone') : (
          <>{t('personalData.neverClosed', { count: neverClosedCount })} <a href={neverClosed}>{t('personalData.neverClosedList')}</a></>
        )}
      </p>
    </Card>
  )
}

function DiscardedMessages({ kept, ...rest }: PartProps) {
  const { t, rich, formatNumber } = useI18n()
  const { days: inDays, messages: numbers } = useRetentionWords()
  const { on, days, waits_to_be_confirmed: waits } = kept.discarded_messages
  return (
    <Card title={t('discardedMessages.title')} line={t('discardedMessages.line')}>
      <ByItself on={on} time={days} waits={waits} limits={limits.days} {...rest}
        count={getDiscardedMessagesConcerned}
        change={({ on: to, time, confirmed }) => setDiscardedMessagesRetention({
          on: to, days: time, confirmed: confirmed && { on, days, ...confirmed },
        })}
        noticeNow={(concerned) => t('discardedMessages.noticeNow', numbers(concerned))} counting={t('discardedMessages.counting')}
        confirmShorter={(wanted, concerned) =>
          t(on ? 'discardedMessages.confirmShorter' : 'discardedMessages.confirmShorterOff', { days: inDays(wanted), ...numbers(concerned) })}
        field={(field) => rich('discardedMessages.field', { days: field })}
        fieldWords={{ label: t('discardedMessages.days'), saveLabel: t('discardedMessages.save'), saved: t('discardedMessages.saved') }}
        words={{
          state: t(waits ? 'personalData.waits' : on ? 'personalData.on' : 'personalData.off'),
          meaning: waits ? t('discardedMessages.whileWaiting') : on ? t('discardedMessages.whileOn', { days: inDays(days) }) : t('discardedMessages.whileOff'),
          turnOn: t('discardedMessages.turnOn'),
          turnOff: t('discardedMessages.turnOff'),
          notice: t('personalData.notice'),
          noticeParts: [t('discardedMessages.noticeWhat', { days: inDays(days) }), t('discardedMessages.noticeForGood')],
          confirm: t('discardedMessages.confirm'),
          confirmOff: t('discardedMessages.confirmOff'),
          turnedOn: t('discardedMessages.turnedOn'),
          turnedOff: t('discardedMessages.turnedOff'),
        }} />
      <p className="hint">
        {t('discardedMessages.hint', { shortest: formatNumber(limits.days.shortest), longest: formatNumber(limits.days.longest) })}
      </p>
    </Card>
  )
}

/** One switch with its time; `N` is how many a time concerns. */
function ByItself<N>({ on, time, waits, limits, count, change, noticeNow, counting, confirmShorter, field, fieldWords, words, reload, onSignedOut }: {
  on: boolean
  time: number
  waits: boolean
  limits: { shortest: number; longest: number }
  /** How many a time concerns now. */
  count: (time: number) => Promise<N>
  /** Changes what is given; `confirmed` has the numbers the agent read. */
  change: (to: { on?: boolean; time?: number; confirmed: N | null }) => Promise<void>
  noticeNow: (concerned: N) => string
  counting: string
  /** What a shorter time asks first. */
  confirmShorter: (time: number, concerned: N) => string
  field: (field: ReactNode) => ReactNode
  fieldWords: { label: string; saveLabel: string; saved: string }
  words: SwitchWords
} & Omit<PartProps, 'kept'>) {
  // The numbers the notice shows, which turning it on is sent with: null until they are read, as they are again once
  // they were refused.
  const [shown, setShown] = useState<N | null>(null)
  const [refusals, setRefusals] = useState(0)

  async function switchTo(to: boolean) {
    try {
      await change({ on: to, confirmed: to ? shown : null })
    } catch (refused) {
      setRefusals((times) => times + 1)
      throw refused
    }
  }

  async function saveTime(wanted: number) {
    let confirmed: N | null = null
    if (wanted < time) {
      confirmed = await count(wanted)
      if (!window.confirm(confirmShorter(wanted, confirmed))) return false
    }
    await change({ time: wanted, confirmed })
    return true
  }

  return (
    <>
      <SwitchWithNotice on={on} unconfirmed={waits} ready={shown !== null} since={null} maySwitch switchTo={switchTo} reload={reload} onSignedOut={onSignedOut}
        noticeAlso={<ConcernedNow key={refusals} time={time} count={count} onSignedOut={onSignedOut} onRead={setShown} words={noticeNow} counting={counting} />}
        words={words} />
      <div>
        <NumberSettingField now={time} least={limits.shortest} most={limits.longest} sentence={field} {...fieldWords} save={saveTime} reload={reload} onSignedOut={onSignedOut} />
      </div>
    </>
  )
}

/** What turning it on concerns now, which `onRead` is given: null until it is read. */
function ConcernedNow<N>({ time, count, words, counting, onRead, onSignedOut }: {
  time: number
  count: (time: number) => Promise<N>
  words: (concerned: N) => string
  counting: string
  onRead: (concerned: N | null) => void
  onSignedOut: () => void
}) {
  const given = useRef(onRead)
  const load = useCallback(async () => {
    given.current(null)
    const concerned = await count(time)
    given.current(concerned)
    return concerned
  }, [time, count])
  const { data, error } = useLoad(load, onSignedOut)
  return (
    <>
      <Problem error={error} />
      <p role="status">{data !== null ? <strong>{words(data)}</strong> : error === null && counting}</p>
    </>
  )
}

/** While the guided step is to be done, or something is not anonymised by itself, says so on the other pages of the administration. */
export function NothingAnonymised({ onSignedOut }: { onSignedOut: () => void }) {
  const { t } = useI18n()
  const { data } = useLoad(getPersonalDataRetention, onSignedOut)
  const reminders = data ? anonymisingReminders(data) : []
  if (reminders.length === 0) return null
  return (
    <p className="notice">
      {reminders.map((reminder) => t(reminder)).join(' ')} <a href={adminHref('personal-data')}>{t(data?.upgrade_step_due ? 'admin.upgradeStep' : 'admin.personalData')}</a>
    </p>
  )
}

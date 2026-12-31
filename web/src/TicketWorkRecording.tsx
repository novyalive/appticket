// Whether the work on tickets is in the activity record, act by act: beside the record, where the
// Administrator role turns it on, after a notice, or off; and in every agent's own account, so that nobody
// is followed without knowing.
import { switchTicketWorkRecording, ticketWorkRecording } from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'
import { useSession } from './session'
import { WorkingStateMark } from './StateMark'
import { SwitchWithNotice } from './SwitchWithNotice'
import { useLoad } from './useAction'

export function TicketWorkRecordingCard({ onChanged, onSignedOut }: { onChanged: () => void; onSignedOut: () => void }) {
  const { t, formatTime } = useI18n()
  const { agent, allCustomers } = useSession()
  const recording = useLoad(ticketWorkRecording, onSignedOut)
  const on = recording.data?.on ?? false
  const since = recording.data?.since
  const reload = async () => {
    await recording.reload()
    onChanged()
  }

  return (
    <Card title={t('ticketWork.title')} line={t('ticketWork.who')}>
      <Problem error={recording.error} />
      {!recording.data
        ? <p className="muted loading-line" role="status">{recording.error === null ? t('ticketWork.loading') : ''}</p>
        : (
          <SwitchWithNotice on={on} since={since && t('ticketWork.since', { date: formatTime(since) })}
            turns={agent.administrator && allCustomers} turn={switchTicketWorkRecording} reload={reload} onSignedOut={onSignedOut}
            words={{
              state: t(on ? 'ticketWork.on' : 'ticketWork.off'),
              meaning: t(on ? 'ticketWork.whileOn' : 'ticketWork.whileOff'),
              turnOn: t('ticketWork.turnOn'),
              turnOff: t('ticketWork.turnOff'),
              notice: t('ticketWork.notice'),
              noticeParts: [t('ticketWork.noticeShown'), t('ticketWork.noticeRead'), t('ticketWork.noticeRules'), t('ticketWork.noticeTold')],
              confirm: t('ticketWork.confirm'),
              confirmOff: t('ticketWork.confirmOff'),
              turnedOn: t('ticketWork.turnedOn'),
              turnedOff: t('ticketWork.turnedOff'),
            }} />
        )}
    </Card>
  )
}

/** The same for the agent whose work it is, whatever their role: only what they are to know. */
export function OwnTicketWork({ onSignedOut }: { onSignedOut: () => void }) {
  const { t, formatTime } = useI18n()
  const { data, error } = useLoad(ticketWorkRecording, onSignedOut)
  return (
    <Card title={t('ticketWork.title')}>
      <Problem error={error} />
      {!data
        ? <p className="muted loading-line" role="status">{error === null ? t('ticketWork.loading') : ''}</p>
        : (
          <>
            <p className="figures-state">
              <WorkingStateMark state={data.on ? 'on' : 'off'}>{t(data.on ? 'ticketWork.on' : 'ticketWork.off')}</WorkingStateMark>
              {data.since && <span className="hint">{t('ticketWork.since', { date: formatTime(data.since) })}</span>}
            </p>
            <p>{t(data.on ? 'ticketWork.yoursOn' : 'ticketWork.yoursOff')}</p>
          </>
        )}
    </Card>
  )
}

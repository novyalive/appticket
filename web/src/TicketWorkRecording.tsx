// Whether the work on tickets is in the activity record, act by act: beside the record, where the
// Administrator role turns it on, after a notice, or off; and in every agent's own account, so that nobody
// is followed without knowing.
import { getSyslogServer, switchTicketWorkRecording, ticketWorkRecording } from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'
import { useSession } from './session'
import { SwitchState, SwitchWithNotice } from './SwitchWithNotice'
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
            maySwitch={agent.administrator && allCustomers} switchTo={switchTicketWorkRecording} reload={reload} onSignedOut={onSignedOut}
            noticeAlso={<SentAtOnce onSignedOut={onSignedOut} />}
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

/** Warns that the entries leave at once, when the syslog server is sent those of tickets already. While that
 * is not known the notice does without: it says on what it depends. */
function SentAtOnce({ onSignedOut }: { onSignedOut: () => void }) {
  const { t } = useI18n()
  const server = useLoad(getSyslogServer, onSignedOut).data?.syslog_server
  // The entries of tickets are all of the least severe.
  const sent = server?.categories.includes('tickets') && server.lowest_severity === 'informational'
  return sent ? <p><strong>{t('ticketWork.noticeSyslog')}</strong></p> : null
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
            <SwitchState on={data.on} since={data.since && t('ticketWork.since', { date: formatTime(data.since) })}>
              {t(data.on ? 'ticketWork.on' : 'ticketWork.off')}
            </SwitchState>
            <p>{t(data.on ? 'ticketWork.yoursOn' : 'ticketWork.yoursOff')}</p>
          </>
        )}
    </Card>
  )
}

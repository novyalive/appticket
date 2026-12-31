// Figures per agent in the administration (ADR 0021): whether they are on, who turned them on or off
// and when, and the button that does, after the notice when it turns them on.
import { figuresPerAgentRecord, switchFiguresPerAgent } from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { Problem } from './Problem'
import { SwitchWithNotice } from './SwitchWithNotice'
import { useLoad } from './useAction'

const loadRecord = () => figuresPerAgentRecord()

/** For who manages roles and has access to all customers, as the Roles tab is. */
export function FiguresPerAgentCard({ onSignedOut }: { onSignedOut: () => void }) {
  const { t, formatTime } = useI18n()
  const record = useLoad(loadRecord, onSignedOut)
  // The last time in the record says how they are now.
  const last = record.data?.[0]
  const on = last?.on ?? false

  return (
    <Card title={t('figuresPerAgent.title')} line={t('figuresPerAgent.who')}>
      <Problem error={record.error} />
      {!record.data
        ? <p className="muted loading-line" role="status">{record.error === null ? t('figuresPerAgent.loading') : ''}</p>
        : (
          <>
            <SwitchWithNotice on={on} maySwitch switchTo={switchFiguresPerAgent} reload={record.reload} onSignedOut={onSignedOut}
              since={last && t(on ? 'figuresPerAgent.onBy' : 'figuresPerAgent.offBy', { name: last.agent_name, date: formatTime(last.at) })}
              words={{
                state: t(on ? 'figuresPerAgent.on' : 'figuresPerAgent.off'),
                meaning: t(on ? 'figuresPerAgent.whileOn' : 'figuresPerAgent.whileOff'),
                turnOn: t('figuresPerAgent.turnOn'),
                turnOff: t('figuresPerAgent.turnOff'),
                notice: t('figuresPerAgent.notice'),
                noticeParts: [t('figuresPerAgent.noticeFollowed'), t('figuresPerAgent.noticeLaws'), t('figuresPerAgent.noticeObligations')],
                confirm: t('figuresPerAgent.confirm'),
                confirmOff: t('figuresPerAgent.confirmOff'),
                turnedOn: t('figuresPerAgent.turnedOn'),
                turnedOff: t('figuresPerAgent.turnedOff'),
              }} />
            {record.data.length > 1 && (
              <details>
                <summary>{t('figuresPerAgent.record')}</summary>
                <ul className="figures-record">
                  {record.data.map((s, i, all) => (
                    <li key={all.length - i}>
                      {t(s.on ? 'figuresPerAgent.onBy' : 'figuresPerAgent.offBy', { name: s.agent_name, date: formatTime(s.at) })}
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </>
        )}
    </Card>
  )
}

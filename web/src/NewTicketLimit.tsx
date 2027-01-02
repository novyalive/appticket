// How many new tickets one address opens by mail within an hour, past which its messages wait in the inbox:
// read by who views the state of the mail, changed by the Administrator role alone.
import { getNewTicketLimit, setNewTicketLimit } from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'
import { NumberSettingField } from './NumberSettingField'
import { Problem } from './Problem'
import { useSession } from './session'
import { useLoad } from './useAction'

export function NewTicketLimitCard({ onSignedOut }: { onSignedOut: () => void }) {
  const { t, rich, formatNumber } = useI18n()
  const { agent, allCustomers } = useSession()
  const changes = agent.administrator && allCustomers
  const { data, error, reload } = useLoad(getNewTicketLimit, onSignedOut)

  async function save(limit: number) {
    await setNewTicketLimit(limit)
    return true
  }

  return (
    <Card title={t('newTicketLimit.title')}>
      <Problem error={error} />
      {data === null
        ? <p className="muted loading-line" role="status">{error === null ? t('newTicketLimit.loading') : ''}</p>
        : (
          <>
            <p className="hint">{t('newTicketLimit.hint')}</p>
            {changes ? (
              // The core and its database hold the same least and most.
              <NumberSettingField now={data.limit} least={1} most={1000} sentence={(number) => rich('newTicketLimit.field', { number })}
                label={t('newTicketLimit.number')} saveLabel={t('newTicketLimit.save')} saved={t('newTicketLimit.saved')}
                save={save} reload={reload} onSignedOut={onSignedOut} />
            ) : (
              <>
                <p>{rich('newTicketLimit.set', { number: <strong>{formatNumber(data.limit)}</strong> })}</p>
                <p className="hint">{t('newTicketLimit.whoChanges')}</p>
              </>
            )}
          </>
        )}
    </Card>
  )
}

// The card of a requester's page that makes a copy of what is kept about them, to be given to them.
import { requesterExport, type RequesterDetail } from './api/client'
import { Card } from './Card'
import { download } from './download'
import { useI18n } from './i18n/context'
import { useExport } from './useExport'
import { WaitingButton } from './WaitingButton'

export function ExportRequester({ requester, onSignedOut }: { requester: RequesterDetail; onSignedOut: () => void }) {
  const { t, locale, errorText } = useI18n()
  const { busy, error, run } = useExport(requester.id, onSignedOut)
  const exportFile = () => void run(async () => {
    const file = await requesterExport(requester.id, locale)
    download(file.name, file.content)
  })
  return (
    <Card title={t('requesterExport.card')}>
      <div className="danger-row">
        <p className="hint">{t('requesterExport.hint')}</p>
        <WaitingButton busy={busy} onClick={exportFile}>{t('requesterExport.export')}</WaitingButton>
      </div>
      <p className="visually-hidden" role="status">{busy ? t('requesterExport.exporting') : ''}</p>
      {error !== null && <p className="error" role="alert">{t('requesterExport.failed', { reason: errorText(error) })}</p>}
    </Card>
  )
}

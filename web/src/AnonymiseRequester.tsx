// The card of a requester's page that anonymises them (AnonymiseCard.tsx).
import { AnonymiseCard, MissingToAnonymise } from './AnonymiseCard'
import { canBeAnonymised } from './anonymising'
import { anonymiseRequester, previewAnonymisingRequester, type RequesterDetail } from './api/client'
import { useI18n } from './i18n/context'

export function AnonymiseRequester({ requester, onChanged, onSignedOut }: {
  requester: RequesterDetail
  /** They are anonymised: reads the page again. */
  onChanged: () => Promise<void>
  onSignedOut: () => void
}) {
  const { t } = useI18n()
  return (
    <AnonymiseCard id={requester.id} whose="requester" done={Boolean(requester.anonymised_at)}
      read={previewAnonymisingRequester} ask={anonymiseRequester} ready={canBeAnonymised}
      goes={() => <li>{t('anonymising.requesterWho')}</li>}
      missing={({ departed_at, not_closed }) => (
        <MissingToAnonymise whose="requester" notClosed={not_closed}
          reasons={departed_at === null && <li>{t('anonymising.requesterNotDeparted')}</li>} />
      )}
      onChanged={onChanged} onSignedOut={onSignedOut} />
  )
}

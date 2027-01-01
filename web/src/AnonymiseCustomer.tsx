// The card of a customer's page that anonymises it, with its requesters and its tickets (AnonymiseCard.tsx). The
// core goes on by itself once it has begun, and the page says so until it is done (Customers.tsx).
import { AnonymiseCard, MissingToAnonymise } from './AnonymiseCard'
import { customerCanBeAnonymised } from './anonymising'
import { anonymiseCustomer, previewAnonymisingCustomer, type CustomerAnonymisingConcerns, type CustomerDetail } from './api/client'
import { Card } from './Card'
import { useI18n } from './i18n/context'

export function AnonymiseCustomer({ customer, onChanged, onSignedOut }: {
  customer: CustomerDetail
  /** It has begun: reads the page again. */
  onChanged: () => Promise<void>
  onSignedOut: () => void
}) {
  const { t } = useI18n()
  const notOffboarded = <li>{t('anonymising.customerActive')}</li>
  // What it concerns is asked only once it can be done, as it takes the core a while.
  if (!customer.offboarded_at) {
    return (
      <Card title={t('anonymising.card')} className="danger-zone anonymising">
        <p className="hint">{t('anonymising.customerHint')}</p>
        <MissingToAnonymise whose="customer" notClosed={[]} reasons={notOffboarded} />
      </Card>
    )
  }
  return (
    <AnonymiseCard id={customer.id} whose="customer" done={Boolean(customer.anonymising_since)}
      read={previewAnonymisingCustomer} ask={anonymiseCustomer} ready={customerCanBeAnonymised}
      goes={(concerns) => <Goes concerns={concerns} />}
      namesThatStay={({ sla, services }) => (sla || services.length > 0) && <>
        {sla && <li>{t('anonymising.customerSla', { name: sla })}</li>}
        {services.length > 0 && <li>{t('anonymising.customerServices', { count: services.length, names: services.join(', ') })}</li>}
      </>}
      missing={({ offboarded_at, not_closed, nested_in_others: nested }) => (
        <MissingToAnonymise whose="customer" notClosed={not_closed} reasons={<>
          {offboarded_at === null && notOffboarded}
          {nested.length > 0 && <li>{t('anonymising.customerNested', { count: nested.length, names: nested.join(', ') })}</li>}
        </>} />
      )}
      onChanged={onChanged} onSignedOut={onSignedOut} />
  )
}

function Goes({ concerns }: { concerns: CustomerAnonymisingConcerns }) {
  const { t } = useI18n()
  const { requesters, not_departed, sites, assets, domains, external_references } = concerns
  return (
    <>
      <li>{t('anonymising.customerWho')}</li>
      {domains > 0 && <li>{t('anonymising.customerDomains', { count: domains })}</li>}
      {external_references > 0 && <li>{t('anonymising.customerReferences', { count: external_references })}</li>}
      {requesters > 0 && <li>{t('anonymising.customerRequesters', { count: requesters })}</li>}
      {not_departed > 0 && <li>{t('anonymising.customerNotDeparted', { count: not_departed })}</li>}
      {sites > 0 && <li>{t('anonymising.customerSites', { count: sites })}</li>}
      {assets > 0 && <li>{t('anonymising.customerAssets', { count: assets })}</li>}
    </>
  )
}

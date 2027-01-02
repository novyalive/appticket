// How an entry of the record says what a setting of the installation was before and after: an SLA, a topic,
// an asset kind, the inbox time limit, how many new tickets one address opens by e-mail, the add-ons' display names
// and their order for live details. The core gives what is new whole, and of a change only the values that changed.
import type { AssetKindIcon, Priority, SecurityRecordEntry, SlaContent, SlaSettings, SlaTime } from './api/client'
import { countryName } from './countries'
import { languages, locales, type Locale } from './i18n/locale'
import type { I18n } from './i18n/translate'
import { valueWords } from './securityRecordWords'
import { timeKinds } from './slaDraft'
import { closedDates, coverageHoursWords, priorities, timeWords } from './slaWords'

type Times = Partial<Record<Priority, { first_response?: SlaTime | null; solution?: SlaTime | null; at_all_hours?: boolean }>>

/** The values that an entry of configuration holds, by the names the core gives them. */
interface Values extends Partial<SlaSettings> {
  name?: string
  sla_name?: string
  is_default?: boolean
  coverage?: SlaContent['coverage']
  national_holidays_closed?: boolean
  closed_days?: string[]
  times?: Times
  limit?: SlaTime | null
  new_tickets_an_hour?: number
  names?: Partial<Record<Locale, string>>
  /** The topic it is under, by its place in the list in English; null at the top. */
  parent_path?: string | null
  seen_by_requesters?: boolean
  /** The topics under one that was retired, retired with it: the first of them, and how many they are in all. */
  retired_with_it?: { topic_path: string }[]
  retired_with_it_count?: number
  moves_with_holder?: boolean
  icon?: AssetKindIcon
  display_name?: string | null
  addons?: string[]
}

/** What stands under an entry of configuration, a line for each value; nothing for the other categories. */
export function settingWords(words: Pick<I18n, 't' | 'locale'>, { category, before, after }: SecurityRecordEntry): string[] {
  if (category !== 'configuration') return []
  const { t, locale } = words
  const old = (before ?? {}) as Values
  const now = (after ?? {}) as Values
  const none = t('securityRecord.setting.none')
  const lines: string[] = []
  /** The value called `what`, when the entry has it, as `say` words it. */
  const value = <Field extends keyof Values>(field: Field, what: string, say: (value: Exclude<Values[Field], undefined>) => string) => {
    const worded = (of: Values) => (of[field] === undefined ? undefined : say(of[field] as Exclude<Values[Field], undefined>))
    lines.push(...valueWords(t, what, worded(old), worded(now)))
  }
  const yesOrNo = (is: boolean) => t(is ? 'securityRecord.setting.yes' : 'securityRecord.setting.no')
  const percent = (share: number) => `${share}%`

  if (now.is_default) lines.push(t('slas.default'))
  value('name', t('slas.name'), (name) => name)
  value('sla_name', t('securityRecord.about.sla'), (name) => name)
  value('coverage', t('slaEditor.coverage'), (coverage) => coverageHoursWords({ coverage, national_holidays_closed: false }, words))
  value('national_holidays_closed', t('securityRecord.setting.holidaysClosed'), yesOrNo)
  value('closed_days', t('securityRecord.setting.closedDays'),
    (closed_days) => closedDates({ coverage: [], national_holidays_closed: false, closed_days }, locale) || none)
  for (const priority of priorities) {
    const [was, is] = [old.times?.[priority], now.times?.[priority]]
    const what = (value: string) => t('securityRecord.setting.ofPriority', { priority: t(`priority.${priority}`), value })
    for (const kind of timeKinds) {
      const worded = (time: SlaTime | null | undefined) => (time === undefined ? undefined : time ? timeWords(time, words) : none)
      // Of a new SLA, only the times it has.
      if (was === undefined && !is?.[kind]) continue
      lines.push(...valueWords(t, what(t(`securityRecord.setting.${kind}`)), worded(was?.[kind]), worded(is?.[kind])))
    }
    if (was?.at_all_hours !== undefined || is?.at_all_hours) {
      const worded = (at: boolean | undefined) => (at === undefined ? undefined : yesOrNo(at))
      lines.push(...valueWords(t, what(t('securityRecord.setting.atAllHours')), worded(was?.at_all_hours), worded(is?.at_all_hours)))
    }
  }

  value('country', t('slas.country'), (country) => countryName(locale, country))
  value('time_zone', t('slas.timeZone'), (zone) => zone)
  value('deadlines_to_respect_percent', t('securityRecord.setting.toRespect'), percent)
  value('at_risk_below_percent', t('securityRecord.setting.atRisk'), percent)
  value('limit', t('securityRecord.setting.limit'), (limit) => (limit ? timeWords(limit, words) : none))
  value('new_tickets_an_hour', t('securityRecord.setting.newTicketsAnHour'), String)

  for (const language of locales) {
    lines.push(...valueWords(t, t('topics.nameIn', { language: languages[language].name }), old.names?.[language], now.names?.[language]))
  }
  value('parent_path', t('topics.under'), (path) => path ?? t('topics.atTheTop'))
  if (now.seen_by_requesters !== undefined) lines.push(t(now.seen_by_requesters ? 'topics.shown' : 'topics.hidden'))
  value('retired_with_it', t('securityRecord.setting.retiredWithIt'), (topics) => {
    const paths = topics.map((topic) => topic.topic_path).join(', ')
    const number = now.retired_with_it_count ?? topics.length
    return number > topics.length ? t('securityRecord.setting.firstOf', { values: paths, number }) : paths
  })
  value('moves_with_holder', t('kinds.placement'), (moves) => t(moves ? 'kinds.movesWithHolder' : 'kinds.staysAtSite'))
  value('icon', t('kinds.icon'), (icon) => t(`kindIcon.${icon}`))
  value('display_name', t('securityRecord.setting.displayName'), (name) => name ?? none)
  value('addons', t('securityRecord.setting.order'), (addons) => addons.join(', '))
  return lines
}

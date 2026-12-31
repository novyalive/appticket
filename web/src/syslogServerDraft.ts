// What the form of the syslog server holds: the server it starts from, what it asks the core for, and
// whether the server there is will be told first.
import type { RecordCategory, SyslogServer, SyslogServerRequest, SyslogSeverity } from './api/client'
import { severities } from './securityRecordWords'

/** The categories sent unless others are chosen, as the core has them (`syslog_server::USUAL_CATEGORIES`). */
const usualCategories: readonly RecordCategory[] = ['security', 'configuration', 'operation']
/** The port of syslog over TLS (RFC 5425), and the one it has by custom without encryption. */
export const usualPort = (encrypted: boolean) => (encrypted ? 6514 : 514)

export interface Draft {
  host: string
  port: string
  encrypted: boolean
  /** Without encryption: that whoever sets the server up knows what that means. Asked each time. */
  acknowledged: boolean
  /** Whether the certificate is checked against an authority given here, and not the public ones. */
  ownAuthority: boolean
  authority: string
  lowest: SyslogSeverity
  categories: readonly RecordCategory[]
}

export const draftOf = (server: SyslogServer | null): Draft => ({
  host: server?.host ?? '',
  port: String(server?.port ?? usualPort(true)),
  encrypted: server?.encrypted ?? true,
  acknowledged: false,
  ownAuthority: Boolean(server?.certificate_authority),
  authority: server?.certificate_authority ?? '',
  lowest: server?.lowest_severity ?? 'informational',
  categories: server?.categories ?? usualCategories,
})

export const requestOf = (draft: Draft): SyslogServerRequest => ({
  host: draft.host,
  port: Number(draft.port),
  encrypted: draft.encrypted,
  unencrypted_acknowledged: !draft.encrypted && draft.acknowledged,
  certificate_authority: draft.encrypted && draft.ownAuthority ? draft.authority : null,
  lowest_severity: draft.lowest,
  categories: [...draft.categories],
})

/**
 * Whether the core tells `server` of its change to what is `asked` before it makes it: when it is reached or
 * checked in another way, or sent less.
 */
export function isToldFirst(server: SyslogServer, asked: SyslogServerRequest): boolean {
  const place = (severity: SyslogSeverity | undefined) => severities.indexOf(severity ?? 'informational')
  return asked.host.trim().toLowerCase() !== server.host
    || asked.port !== server.port
    || asked.encrypted !== server.encrypted
    || (asked.certificate_authority ?? null) !== (server.certificate_authority ?? null)
    || place(asked.lowest_severity) < place(server.lowest_severity)
    || server.categories.some((category) => !(asked.categories ?? usualCategories).includes(category))
}

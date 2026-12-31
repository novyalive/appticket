import { expect, it } from 'vitest'
import type { SyslogServer } from './api/client'
import { draftOf, isToldFirst, requestOf, type Draft } from './syslogServerDraft'

const server: SyslogServer = {
  host: 'logs.example.com', port: 6514, encrypted: true, certificate_authority: 'PEM\n',
  authority_fingerprints: ['sha-256:4F'], lowest_severity: 'warning',
  categories: ['security', 'configuration'],
}

it.each([
  ['nothing', {}, false],
  ['the host written another way', { host: ' Logs.Example.com ' }, false],
  ['the host', { host: 'logs.test' }, true],
  ['the port', { port: '6515' }, true],
  ['the connection', { encrypted: false, acknowledged: true }, true],
  ['the authority', { authority: 'PEM\nPEM\n' }, true],
  ['the public authorities', { ownAuthority: false }, true],
  ['fewer entries', { lowest: 'error' }, true],
  ['more entries', { lowest: 'notice' }, false],
  ['fewer categories', { categories: ['security'] }, true],
  ['one category for another', { categories: ['security', 'operation'] }, true],
  ['more categories', { categories: ['tickets', 'configuration', 'security'] }, false],
] satisfies [string, Partial<Draft>, boolean][])('changing %s', (_, change, told) => {
  expect(isToldFirst(server, requestOf({ ...draftOf(server), ...change }))).toBe(told)
})

it('sends all but the work on tickets, unless other categories are chosen', () => {
  expect(requestOf(draftOf(null)).categories).toEqual(['security', 'configuration', 'operation'])
  expect(requestOf(draftOf(server)).categories).toEqual(['security', 'configuration'])
})

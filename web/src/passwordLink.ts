// The link an agent who has forgotten their password gets by e-mail: `#/new-password/<token>`, which the
// browser keeps to itself, so that no server or proxy logs the token.
const linkRoute = '#/new-password/'

/** The token of the link in an address after the #, if it is one. */
export function passwordTokenIn(hash: string): string | null {
  return hash.startsWith(linkRoute) && hash.length > linkRoute.length ? hash.slice(linkRoute.length) : null
}

/** Takes the link out of the address, so that it stays neither in the history nor on the screen. */
export function dropPasswordLinkFromAddress() {
  if (window.location.hash.startsWith(linkRoute)) {
    window.history.replaceState(null, '', window.location.pathname + window.location.search)
  }
}

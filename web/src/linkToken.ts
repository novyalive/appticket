// The token of a link sent by e-mail, which opens the page of a `route`: `#/new-password/` for an agent who has
// forgotten their password, `#/sign-in/` in the portal. What follows the # the browser keeps to itself, so that
// no server or proxy logs the token.
export type LinkRoute = '#/new-password/' | '#/sign-in/'

/** The token of a link of `route` in an address after the #, if it is one. */
export function tokenIn(route: LinkRoute, hash: string): string | null {
  return hash.startsWith(route) && hash.length > route.length ? hash.slice(route.length) : null
}

/** Takes a link of `route` out of the address, so that it stays neither in the history nor on the screen. */
export function dropFromAddress(route: LinkRoute) {
  if (window.location.hash.startsWith(route)) {
    window.history.replaceState(null, '', window.location.pathname + window.location.search)
  }
}

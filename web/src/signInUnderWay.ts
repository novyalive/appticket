// That a sign-in was left with a step to do, kept for this tab only: whoever reloads the page, or comes back
// to it, starts again, and is told why. Nothing of the sign-in itself is kept here.
const key = 'hd.signInUnderWay'

/** Notes that a step is being asked for, or no longer is. */
export function noteStep(underWay: boolean) {
  try {
    if (underWay) sessionStorage.setItem(key, 'yes')
    else sessionStorage.removeItem(key)
  } catch {
    // Storage refused, as in some private windows: the page starts again without saying why.
  }
}

/** Whether a step was being asked for when the page went. Only reads. */
export function stepWasLeft(): boolean {
  try {
    return sessionStorage.getItem(key) !== null
  } catch {
    return false
  }
}

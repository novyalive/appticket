// Where the documentation is: the site made from the repository's Markdown files (site/), which
// describes the latest release. Its address is given as the UI is built, by HD_DOCS_URL
// (vite.config.ts), and ends with a slash.
const docs: string = import.meta.env.HD_DOCS_URL

/** The guide for agents and administrators. */
export const guideHref = `${docs}guide/`

/** How to install and run the help desk, registering the add-ons included. */
export const deployHref = `${docs}deploy/`

/** What to do after an upgrade before older personal data goes, keeping the attachments included. */
export const afterUpgradeHref = `${docs}upgrading/#after-choose-what-happens-to-older-personal-data`

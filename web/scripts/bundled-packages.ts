// A Vite plugin that says which npm packages are in the bundle, for the image's bill of materials and
// for whoever scans the image: the bundle itself holds their code without their names. For each it
// writes its package.json, with the name, the version and the licence alone, as npm lays them out
// (node_modules/<package>/package.json), which is how a scanner recognises an npm package.
//
// A package is there when code or styles of its own are in the bundle: one that is installed and only
// builds or tests the UI is not, nor one that is imported and left out whole. The few lines that Vite
// writes of its own accord, to load the bundle's parts, are not of a package, and it is not there
// for them.
//
// The list goes beside the build and not into it: the core serves what is in dist/ to everybody.
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { Plugin } from 'vite'

/** A module inside a package: the package's folder, and its path from the outermost node_modules. */
const PACKAGE_MODULE = /^(.*?[\\/](node_modules[\\/](?:.*[\\/]node_modules[\\/])?(?:@[^\\/]+[\\/])?[^\\/]+))[\\/]/
/** A module of code, which has no text in the bundle when nothing of it is used. */
const CODE = /\.[cm]?[jt]sx?(\?|$)/
/** An @import of a package in a stylesheet: neither a path nor an address. */
const STYLE_IMPORT = /@import\s+(?:url\(\s*)?["']?(?![./"'\s]|https?:)([^"')\s;]+)/

export function bundledPackages(directory: string): Plugin {
  return {
    name: 'hd-bundled-packages',
    apply: 'build',
    enforce: 'pre',
    transform(text, id) {
      const imported = /\.css(\?|$)/.test(id) && STYLE_IMPORT.exec(text)
      if (imported) {
        this.error(
          `The stylesheet imports ${imported[1]}, a package that the list of those in the bundle would ` +
            'lack: import it from TypeScript, as the fonts are.',
        )
      }
    },
    generateBundle(_options, bundle) {
      const packages = new Map<string, string>()
      for (const output of Object.values(bundle)) {
        if (output.type !== 'chunk') continue
        for (const [id, module] of Object.entries(output.modules)) {
          const match = PACKAGE_MODULE.exec(id)
          if (match && (module.renderedLength > 0 || !CODE.test(id))) packages.set(match[2], match[1])
        }
      }
      rmSync(directory, { recursive: true, force: true })
      for (const [path, folder] of packages) {
        const { name, version, license } = JSON.parse(readFileSync(join(folder, 'package.json'), 'utf8'))
        if (!name || !version) this.error(`The package.json of ${path} does not say its name and version.`)
        mkdirSync(join(directory, path), { recursive: true })
        writeFileSync(join(directory, path, 'package.json'), JSON.stringify({ name, version, license }) + '\n')
      }
    },
  }
}

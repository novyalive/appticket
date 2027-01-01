import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { build } from 'vite'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { bundledPackages } from './bundled-packages.ts'

let root

/** Writes files, each by its path in the project that the test builds. */
const write = (files) => {
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true })
    writeFileSync(join(root, path), text)
  }
}
const manifest = (name, more = {}) => JSON.stringify({ name, version: '1.2.3', license: 'MIT', type: 'module', ...more })
const bundle = () =>
  build({ root, configFile: false, logLevel: 'silent', plugins: [bundledPackages(join(root, 'dist-packages'))] })
/** The packages in the list, by the folder each is in. */
const listed = (folder = join(root, 'dist-packages'), path = '') =>
  readdirSync(join(folder, path), { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory()
      ? listed(folder, join(path, entry.name))
      : [join(path, entry.name).replaceAll('\\', '/')],
  ).sort()

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'hd-bundled-packages-'))
  write({
    'index.html': '<script type="module" src="/main.js"></script>',
    'main.js': "import { shown } from 'shown'\nimport { unused } from 'unused'\nimport '@styles/sheet/sheet.css'\ndocument.title = shown\n",
    'node_modules/shown/package.json': manifest('shown', { scripts: { test: 'x' }, devDependencies: { tool: '1' } }),
    'node_modules/shown/index.js': "import { inner } from 'inner'\nexport const shown = inner + document.title\n",
    'node_modules/shown/node_modules/inner/package.json': manifest('inner', { version: '0.1.0' }),
    'node_modules/shown/node_modules/inner/index.js': "export const inner = 'of shown' + document.title\n",
    'node_modules/inner/package.json': manifest('inner'),
    'node_modules/inner/index.js': "export const inner = 'nobody takes this one'\n",
    'node_modules/unused/package.json': manifest('unused', { sideEffects: false }),
    'node_modules/unused/index.js': "export const unused = 'left out'\n",
    'node_modules/@styles/sheet/package.json': manifest('@styles/sheet'),
    'node_modules/@styles/sheet/sheet.css': 'body { color: red }\n',
    'node_modules/tool/package.json': manifest('tool'),
    'node_modules/tool/index.js': 'export default 1\n',
  })
})
afterEach(() => rmSync(root, { recursive: true, force: true }))

describe('the packages in the bundle', () => {
  it('are those whose code or styles are in it, and no other that is installed', async () => {
    await bundle()
    expect(listed()).toEqual([
      'node_modules/@styles/sheet/package.json',
      'node_modules/shown/node_modules/inner/package.json',
      'node_modules/shown/package.json',
    ])
  })

  it('have their name, version and licence, and nothing else of their manifest', async () => {
    await bundle()
    const read = (path) => JSON.parse(readFileSync(join(root, 'dist-packages/node_modules', path, 'package.json'), 'utf8'))
    expect(read('shown')).toEqual({ name: 'shown', version: '1.2.3', license: 'MIT' })
    expect(read('shown/node_modules/inner')).toMatchObject({ name: 'inner', version: '0.1.0' })
  })

  it('are those of this build, not of an earlier one', async () => {
    write({ 'dist-packages/node_modules/gone/package.json': manifest('gone') })
    await bundle()
    expect(existsSync(join(root, 'dist-packages/node_modules/gone'))).toBe(false)
  })

  it('fail the build when one has no version', async () => {
    write({ 'node_modules/shown/package.json': JSON.stringify({ name: 'shown', type: 'module' }) })
    await expect(bundle()).rejects.toThrow(/shown.*version/)
  })

  it('fail the build when a stylesheet takes one in a way the list does not see', async () => {
    write({
      'main.js': "import './main.css'\n",
      'main.css': "@import '@styles/sheet/sheet.css';\n",
    })
    await expect(bundle()).rejects.toThrow(/@styles\/sheet\/sheet\.css.*import it from TypeScript/)
  })
})

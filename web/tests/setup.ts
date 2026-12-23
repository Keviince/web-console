import { execFileSync } from 'node:child_process'
import { mkdirSync } from 'node:fs'
import { resolve } from 'node:path'

// CI exports the actual authenticated API response alongside the bridge fixtures.
// Generate it locally as well so tests never maintain a second device catalog.
export default function setup() {
  if (process.env.WEBCONSOLE_PLUGINS_BROWSER_FIXTURE) return
  mkdirSync('test-results', { recursive: true })
  process.env.WEBCONSOLE_PLUGINS_BROWSER_FIXTURE = resolve('test-results/plugins-browser.json')
  execFileSync('go', ['test', './internal/app', '-run', '^TestPluginCatalog$', '-count=1'], {
    cwd: resolve('..'),
    stdio: 'inherit',
  })
}

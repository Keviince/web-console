import { test, expect } from '@playwright/test'
import { readFileSync } from 'node:fs'

const fixturePath = process.env.WEBCONSOLE_NATIVE_BROWSER_FIXTURE
test.skip(!fixturePath, 'Generate with TestNativeBrowserFixtures')
const scripts = fixturePath ? JSON.parse(readFileSync(fixturePath, 'utf8')) : {}

for (const preset of ['unchecked', 'checked', 'manual', 'foreign']) {
  test(`CPA remembers only an automatic same-origin marker (${preset})`, async ({ page }) => {
    await page.route('**/management.html', route => route.fulfill({
      contentType: 'text/html',
      body: `<form>
        <span title="${preset === 'foreign' ? 'https://other.invalid' : new URL(route.request().url()).origin}"></span>
        <input name="cpa-management-key" value="${preset === 'manual' ? 'manual-key' : ''}">
        <input type="checkbox" ${preset === 'checked' ? 'checked' : ''}>
      </form>
      <script>
        const form = document.querySelector('form');
        let remember = form.elements[1].checked;
        form.elements[1].onchange = e => remember = e.target.checked;
        form.onsubmit = e => {
          e.preventDefault();
          if (remember) localStorage.setItem('saved', form.elements[0].value);
          form.dataset.submitted = 'yes';
        };
      </script>${scripts.cpaLogin}`,
    }))
    await page.clock.install()
    await page.goto('/management.html#/login')
    await page.clock.runFor(500)
    const manual = preset === 'manual' || preset === 'foreign'
    expect(await page.evaluate(() => localStorage.getItem('saved'))).toBe(manual ? null : 'webconsole-session')
    expect(await page.locator('form').getAttribute('data-submitted')).toBe(manual ? null : 'yes')
    if (manual) await expect(page.locator('input[type=checkbox]')).not.toBeChecked()
  })
}

test('Client Usage restores cookies only for same-origin management requests with the marker', async ({ page }) => {
  await page.route('**/dashboard', route => route.fulfill({
    contentType: 'text/html',
    body: `<script>window.fetch = async (url, init) => new Response(init.credentials)</script>${scripts.cpaUsage}`,
  }))
  await page.goto('/dashboard')
  const modes = await page.evaluate(async () => {
    const report = '/v0/management/plugins/client-usage/report'
    const mode = async (path: string, key = 'webconsole-session') =>
      (await fetch(path, { credentials: 'omit', headers: { Authorization: 'Bearer ' + key } })).text()
    return Promise.all([
      mode(report + '?start=2026-01-01'), mode('/v8/management/config/access/api-keys'),
      mode(report, 'manual-key'), mode('https://other.invalid' + report),
      mode('/v0/management/plugins/other/report'), mode('/v1/models'),
    ])
  })
  expect(modes).toEqual(['same-origin', 'same-origin', 'omit', 'omit', 'omit', 'omit'])
})

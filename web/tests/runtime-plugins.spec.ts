import { test, expect, type Page } from '@playwright/test'
import { readFileSync } from 'node:fs'

async function manager(page: Page) {
  const builtins = JSON.parse(readFileSync(process.env.WEBCONSOLE_PLUGINS_BROWSER_FIXTURE!, 'utf8'))
  let saved: { manifest: { id: string; auth: { type: string } }; revision: string; enabled: boolean } | undefined
  let seq = 0
  await page.route('**/api/**', async (route) => {
    const req = route.request()
    const { pathname, searchParams } = new URL(req.url())
    const method = req.method()
    if (method !== 'GET') expect(req.headers()['x-csrf-token']).toBe('csrf')
    if (pathname === '/api/me')
      return route.fulfill({ json: { name: 'Admin', csrfToken: 'csrf', deviceDomain: 'portal.example.com' } })
    if (pathname === '/api/services') return route.fulfill({ json: [] })
    if (pathname === '/api/device-plugins')
      return route.fulfill({
        json: saved?.enabled ? [...builtins, { ...saved.manifest, mode: 'auto' }] : builtins,
      })
    const root = '/api/runtime-plugins'
    if (pathname === root + '/preview') {
      expect(method).toBe('POST')
      return route.fulfill({ json: req.postDataJSON() })
    }
    if (pathname === root) {
      if (method === 'GET') return route.fulfill({ json: saved ? [saved] : [] })
      expect(method).toBe('POST')
      expect(saved).toBeUndefined()
      saved = { manifest: req.postDataJSON(), enabled: true, revision: String(++seq) }
    } else {
      if (!saved) throw Error('Missing plugin')
      expect(pathname).toBe(root + '/' + saved.manifest.id)
      expect(searchParams.get('revision')).toBe(saved.revision)
      if (method === 'DELETE') {
        saved = undefined
        return route.fulfill({ json: { ok: true } })
      }
      if (method === 'PUT') {
        if (saved.manifest.auth.type === 'lua') expect(searchParams.get('confirmScript')).toBe('true')
        saved.manifest = req.postDataJSON()
      } else {
        expect(method).toBe('PATCH')
        saved.enabled = req.postDataJSON().enabled
      }
      saved.revision = String(++seq)
    }
    return route.fulfill({ json: saved })
  })
  await page.goto('/')
  const button = (name: string) => page.getByRole('button', { name, exact: true })
  await button('设备插件').click()
  await expect(button('选择文件')).toBeEnabled()
  return { button, upload: page.getByLabel('选择插件文件') }
}

test('review, install, update, export and toggle a Lua plugin without reloading', async ({ page }) => {
  const { button, upload } = await manager(page)
  const download = page.waitForEvent('download')
  await button('Lua 模板').click()
  const template = await download
  expect(template.suggestedFilename()).toBe('custom-challenge-panel.lua')
  const source = readFileSync(await template.path(), 'utf8')
  const file = (text: string) => ({ name: 'panel.lua', mimeType: 'text/plain', buffer: Buffer.from(text) })
  await upload.setInputFiles(file(source))
  await expect(page.getByLabel('Lua 脚本')).toContainText('sha256(challenge.nonce')
  const consent = page.getByRole('checkbox', { name: '我已核对并信任此脚本' })
  await expect(button('确认安装')).toBeDisabled()
  await consent.check()
  await button('确认安装').click()
  await expect(page.getByRole('status')).toContainText('已安装')
  await button('完成').click()
  await button('添加设备').click()
  await page.getByRole('dialog').getByRole('button', { name: 'Challenge Panel' }).click()
  await expect(page.getByLabel('账号')).toBeVisible()
  await button('取消').click()
  await button('设备插件').click()
  await expect(button('选择文件')).toBeEnabled()
  await upload.setInputFiles(file(source.replace('1.0.0', '1.2.0') + '\n-- update'))
  await expect(page.getByText('1.0.0 → 1.2.0')).toBeVisible()
  await expect(button('确认更新')).toBeDisabled()
  await consent.check()
  await button('确认更新').click()
  const exported = page.waitForEvent('download')
  await button('导出').click()
  expect(readFileSync(await (await exported).path(), 'utf8')).toContain('-- update')
  await button('停用').click()
  await button('确认停用').click()
  await button('启用').click()
  await expect(button('确认启用')).toBeDisabled()
  await consent.check()
  await button('确认启用').click()
  await button('卸载').click()
  await button('确认卸载').click()
  await expect(page.getByText(/暂无上传插件/)).toBeVisible()
})

test('mobile upload recovers from invalid files and previews JSON', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  const { button, upload } = await manager(page)
  await upload.setInputFiles({ name: 'bad.lua', mimeType: 'text/plain', buffer: Buffer.from('return {}') })
  await expect(page.getByRole('alert')).toContainText('JSON 配置')
  await upload.setInputFiles('src/plugin-example.json')
  await expect(page.getByText('Cookie · sid')).toBeVisible()
  const dialog = page.getByRole('dialog')
  expect(await dialog.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1)
  await button('确认安装').click()
  await expect(page.getByRole('status')).toContainText('已安装「设备控制面板」')
})

test('manage the shipped adapters exactly like an uploaded Lua package', async ({ page }) => {
  const catalog = JSON.parse(readFileSync(process.env.WEBCONSOLE_PLUGINS_BROWSER_FIXTURE!, 'utf8'))
  const originals = Object.fromEntries(
    ['pikvm', 'nanokvm', 'blikvm', 'glinet', 'openwrt', 'pve', 'esxi', 'tplink', 'xiaomi', 'cpa'].map((id) => {
      const file = readFileSync('../internal/app/devices/' + id + '.lua', 'utf8')
      const [header, source] = file.slice(4).split(']]')
      const m = JSON.parse(header)
      m.auth.script = source.trim()
      return [id, m]
    }),
  )
  const installed = new Map(
    Object.entries(originals).map(([id, manifest]) => [id, { manifest, revision: '1', enabled: true }]),
  )
  await page.route('**/api/**', async (route) => {
    const req = route.request()
    const { pathname, searchParams } = new URL(req.url())
    const method = req.method()
    const root = '/api/runtime-plugins'
    if (pathname === '/api/me')
      return route.fulfill({ json: { name: 'Admin', csrfToken: 'csrf', deviceDomain: 'portal.example.com' } })
    if (pathname === '/api/services') return route.fulfill({ json: [] })
    if (pathname === '/api/device-plugins')
      return route.fulfill({
        json: catalog.filter(
          (p: { id: string }) => ['basic', 'proxy', 'link'].includes(p.id) || installed.get(p.id)?.enabled,
        ),
      })
    if (pathname === root + '/defaults') return route.fulfill({ json: originals })
    if (pathname === root + '/preview') return route.fulfill({ json: req.postDataJSON() })
    if (method === 'GET' && pathname === root) return route.fulfill({ json: Array.from(installed.values()) })
    expect(req.headers()['x-csrf-token']).toBe('csrf')
    if (method === 'DELETE') {
      expect(pathname).toBe(root + '/tplink')
      expect(searchParams.get('revision')).toBe('1')
      installed.delete('tplink')
      return route.fulfill({ json: { ok: true } })
    }
    expect(method).toBe('POST')
    expect(req.postDataJSON()).toEqual(originals.tplink)
    const item = { manifest: req.postDataJSON(), enabled: true, revision: '2' }
    installed.set('tplink', item)
    return route.fulfill({ json: item })
  })
  await page.goto('/')
  const dialog = page.getByRole('dialog')
  const button = (name: string) => dialog.getByRole('button', { name, exact: true })
  await page.getByRole('button', { name: '设备插件' }).click()
  await expect(dialog.getByText('已安装插件 · 10')).toBeVisible()
  await expect(dialog.getByText(/内置类型/)).toContainText('HTTP Basic Auth')
  await expect(dialog.locator('article')).toHaveCount(10)
  await dialog.getByLabel('搜索设备插件').fill('tp-link')
  await expect(dialog.locator('article')).toHaveCount(1)
  const download = page.waitForEvent('download')
  await button('导出').click()
  const file = await download
  expect(file.suggestedFilename()).toBe('tplink.lua')
  await button('卸载').click()
  await button('确认卸载').click()
  await expect(dialog.getByText('已安装插件 · 9')).toBeVisible()
  await button('恢复默认插件').click()
  await expect(dialog.getByText('默认插件库 · 10')).toBeVisible()
  await dialog.getByLabel('搜索设备插件').fill('tplink')
  await button('重新安装').click()
  await expect(button('确认安装')).toBeDisabled()
  await button('取消').click()
  await button('返回已安装').click()
  await dialog
    .getByLabel('选择插件文件')
    .setInputFiles({ name: 'tplink.lua', mimeType: 'text/plain', buffer: readFileSync(await file.path()) })
  await expect(dialog.getByText('/web-static/js/su/su.js', { exact: true })).toBeVisible()
  await expect(dialog.getByLabel('Lua 脚本')).toContainText('before_request')
  await dialog.getByRole('checkbox').check()
  await button('确认安装').click()
  await expect(dialog.getByText('已安装插件 · 10')).toBeVisible()
  await expect(dialog.getByRole('status')).toContainText('TP-Link')
})

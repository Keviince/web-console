import { useEffect, useRef, useState } from 'react'
import { Download, FileJson, LoaderCircle, Puzzle, Upload } from 'lucide-react'
import { Modal } from './Modal'
import { DeviceIcon, type DevicePlugin, type Service } from './devicePlugins'
import luaSample from './plugin-example.lua?raw'
import sample from './plugin-example.json'
import './plugins.css'

type Manifest = {
  schemaVersion: number
  id: string
  version: string
  label: string
  entry: string
  description?: string
  fixedUser?: string
  icon: string
  protocol?: { bridge: string; routes: Record<string, string>; hooks?: string[] }
  auth: {
    type: 'manual' | 'basic' | 'form' | 'json' | 'lua'
    script?: string
    challengePath?: string
    encoding?: string
    loginPath?: string
    checkPath?: string
    sessionCookie?: string
    tokenField?: string
  }
}
type Installed = { manifest: Manifest; revision: string; enabled: boolean }
type Change = {
  kind: 'install' | 'update' | 'disable' | 'enable' | 'remove'
  manifest: Manifest
  current?: Installed
}
type Props = {
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>
  catalog: DevicePlugin[]
  devices: Service[]
  refresh: (id: string) => Promise<void>
  close: () => void
}
const root = '/api/runtime-plugins'
const actions = { install: '安装', update: '更新', disable: '停用', enable: '启用', remove: '卸载' }
const authLabels = {
  manual: '手动登录',
  basic: 'HTTP Basic',
  form: '表单登录',
  json: 'JSON 登录',
  lua: 'Lua 沙箱脚本',
}

function parseLua(text: string): Manifest {
  const match = /^\s*--\[\[([\s\S]*?)\]\]\s*([\s\S]+)$/.exec(text)
  if (!match) throw new Error('Lua 文件开头须包含 --[[ 和 ]] 包围的 JSON 配置，请参考模板')
  const manifest = JSON.parse(match[1])
  if (manifest?.auth?.type !== 'lua' || 'script' in manifest.auth)
    throw new Error('Lua 配置头应指定 auth.type 为 lua，脚本放在配置头之后')
  manifest.auth.script = match[2]
  return manifest
}

function download(m: Manifest) {
  const { script, ...auth } = m.auth
  const json = JSON.stringify({ ...m, auth }, null, 2)
  const source = script ? '--[[\n' + json.replaceAll(']]', '\\u005d\\u005d') + '\n]]\n' + script : json + '\n'
  const url = URL.createObjectURL(new Blob([source], { type: script ? 'text/plain' : 'application/json' }))
  const link = document.createElement('a')
  link.href = url
  link.download = m.id + (script ? '.lua' : '.json')
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function PluginManager({ api, catalog, devices, refresh, close }: Props) {
  const content = useRef<HTMLDivElement>(null)
  const file = useRef<HTMLInputElement>(null)
  const [items, setItems] = useState<Installed[]>([])
  const [query, setQuery] = useState('')
  const [library, setLibrary] = useState<Manifest[] | null>(null)
  const [pending, setPending] = useState<Change | null>(null)
  const [trusted, setTrusted] = useState(false)
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  useEffect(() => {
    let cancelled = false
    api<Installed[]>(root)
      .then((data) => {
        if (!cancelled) setItems(data)
      })
      .catch((e) => {
        if (!cancelled) setError(e.message)
      })
      .finally(() => {
        if (!cancelled) setBusy(false)
      })
    return () => {
      cancelled = true
    }
  }, [])

  const count = (id: string) => devices.filter((d) => d.type === id).length
  const builtins = catalog.filter((p) => !items.some((item) => item.manifest.id === p.id))
  const displayed = (library ?? items.map((i) => i.manifest)).filter((p) =>
    (p.label + ' ' + p.id).toLowerCase().includes(query.trim().toLowerCase()),
  )
  async function toggleLibrary() {
    setNotice('')
    setError('')
    setQuery('')
    if (library) {
      setLibrary(null)
      return
    }
    setBusy(true)
    try {
      const originals = await api<Record<string, Manifest>>(root + '/defaults')
      setLibrary(Object.values(originals))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  async function preview(upload: File) {
    setError('')
    setNotice('')
    setBusy(true)
    try {
      if (!/\.(lua|json)$/i.test(upload.name) || upload.size > 128 * 1024)
        throw new Error('请选择不超过 128 KiB 的 JSON 或 Lua 插件文件')
      const text = await upload.text()
      const parsed: unknown = /\.lua$/i.test(upload.name) ? parseLua(text) : JSON.parse(text)
      setTrusted(false)
      const manifest = await api<Manifest>(root + '/preview', 'POST', parsed)
      const current = items.find((i) => i.manifest.id === manifest.id)
      setPending({ kind: current ? 'update' : 'install', manifest, current })
    } catch (e) {
      setError(e instanceof SyntaxError ? '配置内容不是有效的 JSON，请检查文件格式' : (e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  async function apply(change: Change) {
    const { kind, manifest, current } = change
    setBusy(true)
    setError('')
    setNotice('')
    try {
      let path = current ? `${root}/${manifest.id}?revision=${encodeURIComponent(current.revision)}` : root
      if (kind === 'update' && manifest.auth.type === 'lua' && trusted) path += '&confirmScript=true'
      if (kind === 'remove') {
        await api(path, 'DELETE')
        setItems(items.filter((i) => i.manifest.id !== manifest.id))
      } else {
        const toggle = kind === 'enable' || kind === 'disable'
        const result = await api<Installed>(
          path,
          toggle ? 'PATCH' : current ? 'PUT' : 'POST',
          toggle ? { enabled: kind === 'enable' } : manifest,
        )
        setItems(
          [...items.filter((i) => i.manifest.id !== manifest.id), result].sort((a, b) =>
            a.manifest.id.localeCompare(b.manifest.id),
          ),
        )
      }
      setPending(null)
      setLibrary(null)
      setQuery(``)
      setNotice(`已${actions[kind]}「${manifest.label}」`)
      await refresh(manifest.id)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  useEffect(() => {
    content.current?.closest('dialog')?.scrollTo(0, 0)
  }, [pending, library, error])
  const m = pending?.manifest
  const needsTrust =
    m?.auth.type === 'lua' &&
    (pending?.kind === 'install' || pending?.kind === 'update' || pending?.kind === 'enable')
  return (
    <Modal
      title="设备插件"
      close={() => {
        if (!busy) close()
      }}
    >
      <div className="plugin-body" ref={content}>
        {error && (
          <div className="form-error" role="alert">
            {error}
          </div>
        )}
        {notice && (
          <div role="status" className="plugin-success">
            {notice}
          </div>
        )}
        {pending && m ? (
          <>
            <div className="plugin-heading">
              <FileJson size={20} />
              <h3>
                {actions[pending.kind]}「{m.label}」
              </h3>
            </div>
            <dl className="plugin-info">
              <dt>插件 ID</dt>
              <dd>{m.id}</dd>
              <dt>版本</dt>
              <dd>
                {pending.kind === 'update' && pending.current?.manifest.version + ' → '}
                {m.version}
              </dd>
              <dt>设备入口</dt>
              <dd>{m.entry}</dd>
              <dt>认证方式</dt>
              <dd>{authLabels[m.auth.type]}</dd>
              {m.fixedUser && (
                <>
                  <dt>固定账号</dt>
                  <dd>{m.fixedUser}</dd>
                </>
              )}
              {m.protocol && (
                <>
                  <dt>协议桥接</dt>
                  <dd>{m.protocol.bridge}</dd>
                  {Object.entries(m.protocol.routes).map(([name, path]) => (
                    <div className="plugin-route" key={name}>
                      <dt>{name}</dt>
                      <dd>{path}</dd>
                    </div>
                  ))}
                  {m.protocol.hooks?.length && (
                    <>
                      <dt>扩展钩子</dt>
                      <dd>{m.protocol.hooks.join(' · ')}</dd>
                    </>
                  )}
                </>
              )}
              {m.auth.loginPath && (
                <>
                  {m.auth.challengePath && (
                    <>
                      <dt>挑战请求</dt>
                      <dd>GET {m.auth.challengePath}</dd>
                    </>
                  )}
                  <dt>登录请求</dt>
                  <dd>POST {m.auth.loginPath}</dd>
                  <dt>会话检查</dt>
                  <dd>GET {m.auth.checkPath}</dd>
                  <dt>会话来源</dt>
                  <dd>
                    {m.auth.sessionCookie
                      ? 'Cookie · ' + m.auth.sessionCookie
                      : 'Bearer · ' + (m.auth.tokenField ?? 'token()')}
                  </dd>
                </>
              )}
            </dl>
            {pending.kind === 'install' || pending.kind === 'update' ? (
              <>
                <p>
                  请核对认证方式和请求路径。自动登录会向设备配置的地址提交凭据。更新会保留当前启停状态和已保存的设备入口。
                </p>
                <details>
                  <summary>查看完整插件配置</summary>
                  <pre>{JSON.stringify(m, null, 2)}</pre>
                </details>
              </>
            ) : null}
            {needsTrust && (
              <>
                <p className="plugin-warn">
                  脚本可以读取本设备的账号和密码，并决定发给设备的登录内容。请核对代码和接口，只安装可信来源的脚本。
                </p>
                {count(m.id) > 0 && (
                  <p className="plugin-warn">
                    下次自动登录时，此脚本将读取 {count(m.id)} 台关联设备各自保存的凭据。
                  </p>
                )}
                <pre aria-label="Lua 脚本">{m.auth.script}</pre>
                <label className="plugin-consent">
                  <input type="checkbox" checked={trusted} onChange={(e) => setTrusted(e.target.checked)} />
                  我已核对并信任此脚本
                </label>
              </>
            )}
            {count(m.id) > 0 && pending.kind !== 'enable' && (
              <p className="plugin-warn">将断开 {count(m.id)} 台关联设备的会话，设备配置和凭据会保留。</p>
            )}
            {pending.kind === 'remove' && <p>卸载后，这个类型将从工作台移除。可以先导出插件文件留作备份。</p>}
          </>
        ) : (
          <>
            <div className="plugin-drop">
              <div className="plugin-emblem">
                <Puzzle size={23} />
              </div>
              <div>
                <h3>上传设备插件</h3>
                <p>支持 JSON 配置和 Lua 脚本。预览后安装，同 ID 文件可更新。</p>
              </div>
              <input
                hidden
                ref={file}
                type="file"
                accept=".json,.lua,application/json"
                aria-label="选择插件文件"
                onChange={(e) => {
                  const selected = e.target.files?.[0]
                  e.target.value = ''
                  if (selected) void preview(selected)
                }}
              />
              <button className="button primary" disabled={busy} onClick={() => file.current?.click()}>
                <Upload size={15} />
                选择文件
              </button>
            </div>
            <div className="plugin-tools">
              <span>文件里请勿写入真实密码或令牌。</span>
              <button onClick={() => download(sample as Manifest)}>
                <Download size={14} />
                JSON 模板
              </button>
              <button onClick={() => download(parseLua(luaSample))}>
                <Download size={14} />
                Lua 模板
              </button>
            </div>
            <div className="plugin-list-heading">
              <h3>
                {library ? '默认插件库' : '已安装插件'} · {library?.length ?? items.length}
              </h3>
              <button disabled={busy} onClick={toggleLibrary}>
                {library ? '返回已安装' : '恢复默认插件'}
              </button>
            </div>
            {library ? (
              <p>选择一个随程序提供的版本。确认后仅恢复所选插件，保留原有启停状态。建议先导出当前版本。</p>
            ) : (
              !busy && !error && <p>内置类型 · {builtins.map((p) => p.label).join('、')}</p>
            )}
            {!busy && !items.length && !error && !library && (
              <p className="plugin-empty">暂无上传插件。内置设备类型始终可用。</p>
            )}
            {(library?.length ?? items.length) > 4 && (
              <input
                type="search"
                aria-label="搜索设备插件"
                placeholder="搜索名称或插件 ID"
                className="plugin-search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            )}
            {!displayed.length && query && <p className="plugin-empty">没有匹配的插件</p>}
            {displayed.map((plugin) => {
              const item = items.find((i) => i.manifest.id === plugin.id)
              const used = count(plugin.id)
              const plan = (kind: Change['kind']) => {
                setNotice('')
                setError('')
                setTrusted(false)
                setPending({ kind, manifest: plugin, current: item })
              }
              return (
                <article className="plugin-item" key={plugin.id}>
                  <div className="plugin-meta">
                    <DeviceIcon plugin={{ ...plugin, mode: 'auto' }} />
                    <div>
                      <h4>
                        {plugin.label}{' '}
                        {item && (
                          <span className={item.enabled ? 'enabled' : ''}>
                            {item.enabled ? '已启用' : '已停用'}
                          </span>
                        )}
                      </h4>
                      <p>
                        {plugin.id} · v{plugin.version} · {plugin.auth.type === 'lua' ? 'Lua' : 'JSON'} · {used}{' '}
                        台设备
                      </p>
                    </div>
                  </div>
                  <div className="plugin-controls">
                    <button disabled={busy} onClick={() => download(plugin)}>
                      导出
                    </button>
                    {library || !item ? (
                      <button disabled={busy} onClick={() => plan(item ? 'update' : 'install')}>
                        {item ? '恢复此版' : '重新安装'}
                      </button>
                    ) : (
                      <>
                        <button disabled={busy} onClick={() => plan(item.enabled ? 'disable' : 'enable')}>
                          {item.enabled ? '停用' : '启用'}
                        </button>
                        <button
                          className="remove-plugin"
                          disabled={busy || used > 0}
                          title={used ? '请先更换关联设备的类型或删除关联设备' : '卸载插件'}
                          onClick={() => plan('remove')}
                        >
                          卸载
                        </button>
                      </>
                    )}
                  </div>
                </article>
              )
            })}
          </>
        )}
        {busy && <LoaderCircle size={18} className="spin" aria-label="正在处理" />}
      </div>
      <div className="modal-actions">
        {pending ? (
          <>
            <button
              className="button secondary"
              disabled={busy}
              onClick={() => {
                setPending(null)
                setError('')
              }}
            >
              取消
            </button>
            <button
              className={pending.kind === 'remove' ? 'button danger' : 'button primary'}
              disabled={busy || (needsTrust && !trusted)}
              onClick={() => apply(pending)}
            >
              确认{actions[pending.kind]}
            </button>
          </>
        ) : (
          <button className="button secondary" disabled={busy} onClick={close}>
            完成
          </button>
        )}
      </div>
    </Modal>
  )
}

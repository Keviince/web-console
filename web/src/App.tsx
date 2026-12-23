import { useEffect, useState } from 'react'
import {
  Activity,
  ArrowUpRight,
  Check,
  ChevronRight,
  CircleHelp,
  Folder,
  Globe,
  LayoutGrid,
  Link2,
  LoaderCircle,
  LockKeyhole,
  LogOut,
  Monitor,
  MoreHorizontal,
  Network,
  Plus,
  Puzzle,
  Search,
  Server,
  Settings2,
  ShieldCheck,
  X,
} from 'lucide-react'

import { PluginManager } from './PluginManager'
import { Modal } from './Modal'
import { Editor } from './DeviceEditor'
import { DeviceIcon, type DevicePlugin, type Service } from './devicePlugins'
type Me = { name: string; csrfToken: string; deviceDomain: string }
type Notice = { text: string; error?: boolean }
export default function App() {
  const [me, setMe] = useState<Me | null>(null)
  const [ready, setReady] = useState(false)
  const [plugins, setPlugins] = useState<DevicePlugin[]>([])
  const [services, setServices] = useState<Service[]>([])
  const [search, setSearch] = useState('')
  const [group, setGroup] = useState('全部设备')
  const [kind, setKind] = useState('all')
  const [editing, setEditing] = useState<Service | null>(null)
  const [notice, setNotice] = useState<Notice | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [tested, setTested] = useState<Record<string, boolean>>({})
  const [menu, setMenu] = useState<string | null>(null)
  const [deleting, setDeleting] = useState<Service | null>(null)
  const [managing, setManaging] = useState(false)
  const [help, setHelp] = useState(false)

  async function api<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
    const response = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers: {
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...(method !== 'GET' ? { 'X-CSRF-Token': me?.csrfToken ?? '' } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
    if (response.status === 401) {
      setMe(null)
      setServices([])
      throw new Error('登录已过期，请重新登录 Authentik')
    }
    const result = await response.json()
    if (!response.ok) throw new Error(result.error || '请求失败，请稍后重试')
    return result as T
  }
  async function refreshPlugins(id: string) {
    const [catalog, devices] = await Promise.all([
      api<DevicePlugin[]>('/api/device-plugins'),
      api<Service[]>('/api/services'),
    ])
    setPlugins(catalog)
    setServices(devices)
    setTested((t) => {
      const next = { ...t }
      for (const d of devices) if (d.type === id) delete next[d.id]
      return next
    })
    if (kind !== 'all' && !catalog.some((p) => p.id === kind)) setKind('all')
  }
  async function load() {
    setServices(await api<Service[]>('/api/services'))
  }
  useEffect(() => {
    let cancelled = false
    fetch('/api/me')
      .then(async (r) => {
        if (r.status === 401) return
        if (!r.ok) throw new Error('无法连接门户服务')
        const user = (await r.json()) as Me
        const [response, catalog] = await Promise.all([fetch('/api/services'), fetch('/api/device-plugins')])
        if (!response.ok) throw new Error('无法读取设备列表')
        if (!catalog.ok) throw new Error('无法读取设备插件，请检查服务版本')
        const devices = (await response.json()) as Service[]
        const available = (await catalog.json()) as DevicePlugin[]
        if (!Array.isArray(available) || !available.length) throw new Error('没有可用的设备插件')
        if (!cancelled) {
          setMe(user)
          setServices(devices)
          setPlugins(available)
        }
      })
      .catch((e) => {
        if (!cancelled) setNotice({ text: e.message, error: true })
      })
      .finally(() => {
        if (!cancelled) setReady(true)
      })
    return () => {
      cancelled = true
    }
  }, [])
  useEffect(() => {
    if (!notice) return
    const timer = setTimeout(() => setNotice(null), 6500)
    return () => clearTimeout(timer)
  }, [notice])
  useEffect(() => {
    if (!menu) return
    const dismiss = () => setMenu(null)
    window.addEventListener('click', dismiss)
    return () => window.removeEventListener('click', dismiss)
  }, [menu])

  async function openDevice(service: Service) {
    // Open synchronously in the user's gesture so browsers do not block the new tab.
    const tab = window.open('about:blank', '_blank')
    if (!tab) {
      setNotice({ text: '浏览器阻止了新标签页，请允许此网站打开弹出窗口', error: true })
      return
    }
    tab.opener = null
    setBusy(service.id + ':open')
    try {
      const result = await api<{ url: string }>(`/api/services/${service.id}/launch`, 'POST')
      tab.location.replace(result.url)
    } catch (e) {
      tab.close()
      setNotice({ text: (e as Error).message, error: true })
    } finally {
      setBusy(null)
    }
  }
  async function testDevice(service: Service) {
    setMenu(null)
    setBusy(service.id + ':test')
    try {
      const result = await api<{ message: string }>(`/api/services/${service.id}/test`, 'POST')
      setTested((t) => ({ ...t, [service.id]: true }))
      setNotice({ text: `${service.name}：${result.message}` })
    } catch (e) {
      setTested((t) => ({ ...t, [service.id]: false }))
      setNotice({ text: (e as Error).message, error: true })
    } finally {
      setBusy(null)
    }
  }
  async function deleteDevice(service: Service) {
    setBusy(service.id + ':delete')
    try {
      await api(`/api/services/${service.id}`, 'DELETE')
      await load()
      setDeleting(null)
      setNotice({ text: '设备已移除' })
    } catch (e) {
      setNotice({ text: (e as Error).message, error: true })
    } finally {
      setBusy(null)
    }
  }
  async function logout() {
    try {
      await api('/api/logout', 'POST')
      setMe(null)
      setServices([])
    } catch (e) {
      setNotice({ text: (e as Error).message, error: true })
    }
  }
  const groups = [...new Set(services.map((s) => s.group).filter(Boolean))].sort((a, b) =>
    a.localeCompare(b, 'zh-CN'),
  )
  const filtered = services
    .filter(
      (s) =>
        (group === '全部设备' || (group === '未分组' ? !s.group : s.group === group)) &&
        (kind === 'all' || s.type === kind) &&
        `${s.name} ${s.group} ${s.upstreamUrl} ${s.notes}`.toLowerCase().includes(search.toLowerCase()),
    )
    .sort((a, b) => a.name.localeCompare(b.name, 'zh-CN'))
  const byId = new Map(plugins.map((p) => [p.id, p]))
  const automatic = services.filter((s) => byId.get(s.type)?.mode === 'auto' && s.hasCredentials).length
  const empty: Service = {
    id: '',
    name: '',
    slug: '',
    type: plugins[0]?.id ?? '',
    upstreamUrl: '',
    entryPath: '',
    group: '',
    notes: '',
    hasCredentials: false,
  }

  if (!ready)
    return (
      <div className="loading">
        <LoaderCircle className="spin" />
        <span>正在连接工作台…</span>
      </div>
    )
  if (!me)
    return (
      <div className="login-page">
        <div className="login-grid" />
        <main className="login-card">
          <Brand />
          <div className="login-icon">
            <ShieldCheck size={36} />
          </div>
          <div className="eyebrow">YOUR INFRASTRUCTURE, ONE PLACE</div>
          <h1>所有设备，一个入口。</h1>
          <p>
            连接你的管理后台，让每次访问更简单。
            <br />
            使用 Authentik 登录设备工作台。
          </p>
          <a className="button primary login-button" href="/auth/login">
            <LockKeyhole size={17} />
            使用 Authentik 登录
            <ArrowUpRight size={17} />
          </a>
          <div className="login-foot">
            <ShieldCheck size={14} />
            你的设备仍使用原有认证
          </div>
        </main>
        {notice && <Toast notice={notice} close={() => setNotice(null)} />}
      </div>
    )

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <Brand />
        <div className="workspace">
          <span className="workspace-icon">
            <Network size={19} />
          </span>
          <div>
            <strong>个人工作空间</strong>
            <small>设备管理门户</small>
          </div>
          <span className="status-dot" />
        </div>
        <div className="nav-label">工作台</div>
        <button
          className={`nav-item ${group === '全部设备' ? 'active' : ''}`}
          onClick={() => setGroup('全部设备')}
        >
          <LayoutGrid size={18} />
          全部设备<span className="nav-count">{services.length}</span>
        </button>
        <div className="nav-label group-label">
          设备分组<span>{groups.length}</span>
        </div>
        {groups.map((g) => (
          <button className={`nav-item ${group === g ? 'active' : ''}`} key={g} onClick={() => setGroup(g)}>
            <Folder size={17} />
            {g}
            <span className="nav-count">{services.filter((s) => s.group === g).length}</span>
          </button>
        ))}
        {services.some((s) => !s.group) && (
          <button className={`nav-item ${group === '未分组' ? 'active' : ''}`} onClick={() => setGroup('未分组')}>
            <Folder size={17} />
            未分组
          </button>
        )}
        <div className="sidebar-bottom">
          <div className="security-note">
            <ShieldCheck size={20} />
            <div>
              <strong>统一身份认证</strong>
              <small>通过 Authentik 连接</small>
            </div>
          </div>
          <button className="nav-item" onClick={() => setHelp(true)}>
            <CircleHelp size={17} />
            使用说明
            <ArrowUpRight size={14} />
          </button>
          <div className="user-row">
            <div className="avatar">{me.name.slice(0, 1).toUpperCase()}</div>
            <div>
              <strong>{me.name}</strong>
              <small>个人管理员</small>
            </div>
            <button className="icon-button" aria-label="退出登录" title="退出登录" onClick={logout}>
              <LogOut size={17} />
            </button>
          </div>
        </div>
      </aside>
      <div className="main-shell">
        <header className="topbar">
          <div>
            <span>工作空间</span>
            <ChevronRight size={14} />
            <strong>设备工作台</strong>
          </div>
          <div className="topbar-right">
            <button className="icon-button mobile-logout" aria-label="退出登录" title="退出登录" onClick={logout}>
              <LogOut size={17} />
            </button>
            <button className="plugin-trigger" onClick={() => setManaging(true)}>
              <Puzzle size={16} />
              设备插件
            </button>
            <span className="auth-badge">
              <ShieldCheck size={14} />
              Authentik 已连接
            </span>
            <button className="icon-button" aria-label="使用说明" onClick={() => setHelp(true)}>
              <CircleHelp size={19} />
            </button>
          </div>
        </header>
        <main className="content">
          <div className="page-title">
            <div>
              <div className="eyebrow">DEVICE WORKSPACE</div>
              <h1>
                你的设备工作台<span className="title-dot">.</span>
              </h1>
              <p>集中管理，轻松进入每一个后台。</p>
            </div>
            <button className="button primary" onClick={() => setEditing({ ...empty })}>
              <Plus size={18} />
              添加设备
            </button>
          </div>
          <section className="stats" aria-label="设备统计">
            <Stat
              icon={<Server size={20} />}
              label="已接入设备"
              value={services.length}
              detail="你的所有管理入口"
            />
            <Stat
              icon={<LockKeyhole size={20} />}
              label="自动登录已配置"
              value={automatic}
              detail="已保存设备登录凭据"
            />
            <Stat icon={<Folder size={20} />} label="设备分组" value={groups.length} detail="让设备井然有序" />
          </section>
          <section className="devices-section">
            <div className="section-heading">
              <div>
                <h2>
                  {group}
                  <span>{filtered.length}</span>
                </h2>
                <p>点击进入原管理后台，在独立标签页中打开。</p>
              </div>
              <div className="view-label">
                <LayoutGrid size={15} />
                卡片视图
              </div>
            </div>
            <div className="toolbar">
              <select
                className="mobile-groups"
                aria-label="筛选分组"
                value={group}
                onChange={(e) => setGroup(e.target.value)}
              >
                <option value="全部设备">全部设备</option>
                {groups.map((g) => (
                  <option value={g} key={g}>
                    {g}
                  </option>
                ))}
                {services.some((s) => !s.group) && <option value="未分组">未分组</option>}
              </select>
              <div className="type-tabs" role="group" aria-label="设备类型">
                <button className={kind === 'all' ? 'selected' : ''} onClick={() => setKind('all')}>
                  全部
                </button>
                {plugins.map((p) => (
                  <button key={p.id} className={kind === p.id ? 'selected' : ''} onClick={() => setKind(p.id)}>
                    {p.label}
                  </button>
                ))}
              </div>
              <label className="search-box">
                <Search size={17} />
                <input
                  aria-label="搜索设备"
                  placeholder="搜索设备、地址或分组…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
                {search && (
                  <button className="icon-button" aria-label="清除搜索" onClick={() => setSearch('')}>
                    <X size={14} />
                  </button>
                )}
              </label>
            </div>
            <div className="device-grid">
              {filtered.map((s) => {
                const plugin = byId.get(s.type)
                return (
                  <article className="device-card" key={s.id}>
                    <div className="card-top">
                      <div className={`device-icon ${s.type}`}>
                        <DeviceIcon plugin={plugin} />
                      </div>
                      <div className="card-menu">
                        <button
                          className="icon-button"
                          aria-label={`管理 ${s.name}`}
                          onClick={(e) => {
                            e.stopPropagation()
                            setMenu(menu === s.id ? null : s.id)
                          }}
                        >
                          <MoreHorizontal size={20} />
                        </button>
                        {menu === s.id && (
                          <div className="dropdown" onClick={(e) => e.stopPropagation()}>
                            <button
                              disabled={!plugin}
                              onClick={() => {
                                setEditing(s)
                                setMenu(null)
                              }}
                            >
                              <Settings2 size={14} />
                              编辑设备
                            </button>
                            {plugin && plugin.mode !== 'link' && (
                              <button disabled={!!busy} onClick={() => testDevice(s)}>
                                <Activity size={14} />
                                测试连接
                              </button>
                            )}
                            <button
                              className="danger-text"
                              onClick={() => {
                                setDeleting(s)
                                setMenu(null)
                              }}
                            >
                              <X size={14} />
                              移除设备
                            </button>
                          </div>
                        )}
                      </div>
                    </div>
                    <div className="card-description">
                      <div className="device-type">
                        {plugin?.label ?? s.type}
                        <span> / {s.group || '未分组'}</span>
                      </div>
                      <h3>{s.name}</h3>
                      <div className="device-address">
                        <Globe size={12} />
                        <span>{s.upstreamUrl}</span>
                      </div>
                      <p>{s.notes || plugin?.description || '在浏览器中访问此服务'}</p>
                    </div>
                    <div className="card-status">
                      {!plugin ? (
                        <span className="failed">插件不可用 · 请恢复对应插件</span>
                      ) : busy === s.id + ':test' ? (
                        <>
                          <LoaderCircle size={13} className="spin" />
                          正在测试连接
                        </>
                      ) : tested[s.id] === false ? (
                        <span className="failed">
                          <span className="status-dot" />
                          最近测试失败
                        </span>
                      ) : tested[s.id] === true ? (
                        <>
                          <span className="status-dot" />
                          最近测试通过
                        </>
                      ) : plugin.mode === 'manual' ? (
                        <>
                          <ShieldCheck size={13} />
                          代理访问 · 手动登录
                        </>
                      ) : plugin.mode === 'link' ? (
                        <>
                          <Link2 size={13} />
                          直接打开原地址
                        </>
                      ) : s.hasCredentials ? (
                        <>
                          <LockKeyhole size={13} />
                          自动登录已配置
                        </>
                      ) : (
                        <span className="needs-setup">
                          <LockKeyhole size={13} />
                          待配置登录凭据
                        </span>
                      )}
                    </div>
                    <button className="open-button" disabled={!plugin || !!busy} onClick={() => openDevice(s)}>
                      {busy === s.id + ':open' ? (
                        <LoaderCircle size={15} className="spin" />
                      ) : (
                        <span>进入管理后台</span>
                      )}
                      <ArrowUpRight size={17} />
                    </button>
                  </article>
                )
              })}
              {!search && kind === 'all' && (
                <button
                  className="add-card"
                  onClick={() =>
                    setEditing({ ...empty, group: group === '全部设备' || group === '未分组' ? '' : group })
                  }
                >
                  <span>
                    <Plus size={24} />
                  </span>
                  <strong>接入新设备</strong>
                  <small>把下一个管理入口放在这里</small>
                </button>
              )}
            </div>
            {filtered.length === 0 && (search || kind !== 'all') && (
              <div className="empty-results">
                <Search size={27} />
                <h3>没有找到匹配的设备</h3>
                <p>试试其他关键词或设备类型。</p>
                <button
                  className="button secondary"
                  onClick={() => {
                    setSearch('')
                    setKind('all')
                  }}
                >
                  清除筛选
                </button>
              </div>
            )}
          </section>
          <footer className="content-footer">
            <span>
              <ShieldCheck size={14} />
              设备凭据加密保存
            </span>
            <span>
              web-console <span className="footer-divider">/</span> 你的基础设施工作台
            </span>
          </footer>
        </main>
      </div>
      {editing && (
        <Editor
          plugins={plugins}
          service={editing}
          domain={me.deviceDomain}
          groups={groups}
          busy={busy === 'save'}
          close={() => setEditing(null)}
          save={async (service, username, password) => {
            setBusy('save')
            try {
              const payload = {
                ...service,
                ...(byId.get(service.type)?.mode === 'auto' && (username || password)
                  ? { credentials: { username, password } }
                  : {}),
              }
              const saved = await api<Service>(
                service.id ? `/api/services/${service.id}` : '/api/services',
                service.id ? 'PUT' : 'POST',
                payload,
              )
              await load()
              setTested((t) => {
                const next = { ...t }
                delete next[saved.id]
                return next
              })
              setEditing(null)
              setNotice({ text: service.id ? '设备配置已更新，请重新打开设备标签页' : '设备已接入工作台' })
            } catch (e) {
              await load().catch(() => {})
              throw e
            } finally {
              setBusy(null)
            }
          }}
        />
      )}
      {deleting && (
        <Modal title="移除设备" close={() => setDeleting(null)}>
          <p className="modal-text">
            将从门户移除「{deleting.name}」，并撤销相关代理会话。设备本身的配置不受影响。
          </p>
          <div className="modal-actions">
            <button className="button secondary" onClick={() => setDeleting(null)}>
              取消
            </button>
            <button className="button danger" disabled={!!busy} onClick={() => deleteDevice(deleting)}>
              移除设备
            </button>
          </div>
        </Modal>
      )}
      {managing && (
        <PluginManager
          api={api}
          catalog={plugins}
          devices={services}
          refresh={refreshPlugins}
          close={() => setManaging(false)}
        />
      )}
      {help && (
        <Modal title="使用你的设备工作台" close={() => setHelp(false)}>
          <div className="help-content">
            <h3>1. 接入设备</h3>
            <p>
              当前可自动登录的类型包括
              {plugins
                .filter((p) => p.mode === 'auto')
                .map((p) => p.label)
                .join('、')}
              。
              其他后台可选择手动登录代理，通过子域名访问并自行登录。普通链接直接打开填写的地址。代理设备使用独立子域名，DNS
              与反向代理需指向 web-console。
            </p>
            <h3>2. 配置自动登录</h3>
            <p>输入设备原有账号密码，保存后使用「测试连接」验证。凭据只用于后端登录，不会回显。</p>
            <h3>3. 一键进入后台</h3>
            <p>
              管理页面在新标签页打开。验证码或二次验证需要在原页面手动完成。PiKVM 画面可使用 Direct H.264 或
              MJPEG；WebRTC 还取决于你的网络连通性。
            </p>
            <h3>退出时</h3>
            <p>门户退出会撤销关联的设备代理访问并关闭长连接。设备通过原内网地址访问时仍保留原来的登录方式。</p>
          </div>
        </Modal>
      )}
      {notice && <Toast notice={notice} close={() => setNotice(null)} />}
    </div>
  )
}

function Brand() {
  return (
    <div className="brand">
      <span className="brand-icon">
        <Monitor size={23} />
        <i />
      </span>
      <span>
        web-console<small>DEVICE ACCESS</small>
      </span>
    </div>
  )
}
function Stat({
  icon,
  label,
  value,
  detail,
}: {
  icon: React.ReactNode
  label: string
  value: number
  detail: string
}) {
  return (
    <div className="stat">
      <div>
        <span>{label}</span>
        <strong>{value.toString().padStart(2, '0')}</strong>
        <small>{detail}</small>
      </div>
      <div className="stat-icon">{icon}</div>
    </div>
  )
}
function Toast({ notice, close }: { notice: Notice; close: () => void }) {
  return (
    <div role={notice.error ? 'alert' : 'status'} className={`toast ${notice.error ? 'error' : ''}`}>
      {notice.error ? <CircleHelp size={19} /> : <Check size={19} />}
      <span>{notice.text}</span>
      <button className="icon-button" aria-label="关闭提示" onClick={close}>
        <X size={16} />
      </button>
    </div>
  )
}

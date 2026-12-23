import { useState, type FormEvent } from 'react'
import { Check, LoaderCircle, LockKeyhole, Settings2 } from 'lucide-react'
import { Modal } from './Modal'
import { DeviceIcon, optionValues, withOptions, type DevicePlugin, type Service } from './devicePlugins'

export function Editor({
  plugins,
  service,
  domain,
  groups,
  busy,
  close,
  save,
}: {
  plugins: DevicePlugin[]
  service: Service
  domain: string
  groups: string[]
  busy: boolean
  close: () => void
  save: (s: Service, username: string, password: string) => Promise<void>
}) {
  const [draft, setDraft] = useState({ ...service })
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [advanced, setAdvanced] = useState(false)
  const [tlsMode, setTlsMode] = useState(service.certificatePin ? 'pin' : 'ca')
  const patch = <K extends keyof Service>(field: K, value: Service[K]) =>
    setDraft((s) => ({ ...s, [field]: value }))
  const plugin = plugins.find((p) => p.id === draft.type)!
  const values = optionValues(plugin, draft)
  const auto = plugin.mode === 'auto'
  const link = plugin.mode === 'link'
  function changeType(type: string) {
    if (type === draft.type) return
    setDraft({ ...draft, type, entryPath: '', tplinkProtocol: undefined, options: undefined })
    setUsername('')
    setPassword('')
    setError('')
  }
  async function submit(e: FormEvent) {
    e.preventDefault()
    if (busy) return
    setError('')
    const account = plugin.fixedUser ? (password ? plugin.fixedUser : '') : username
    if (plugin.noUserColon && account.includes(':')) {
      setError(plugin.label + ' 用户名不能包含冒号')
      return
    }
    if (auto && service.hasCredentials && !password && draft.type !== service.type) {
      setError('更换设备类型后，请重新输入凭据')
      return
    }
    if (auto && !!account !== !!password) {
      setError('更新凭据时，请同时填写账号和密码')
      return
    }
    try {
      await save(withOptions(plugin, draft), account, password)
    } catch (e) {
      setError((e as Error).message)
    }
  }
  return (
    <Modal
      title={service.id ? '编辑设备' : '添加设备'}
      close={() => {
        if (!busy) close()
      }}
    >
      <form onSubmit={submit}>
        <div className="editor-body">
          <div className="field">
            <label id="device-type">设备类型</label>
            <div className="kind-picker" role="group" aria-labelledby="device-type">
              {plugins.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  aria-pressed={p.id === draft.type}
                  className={draft.type === p.id ? 'chosen' : ''}
                  onClick={() => changeType(p.id)}
                >
                  <DeviceIcon plugin={p} />
                  {p.label}
                  {draft.type === p.id && <Check size={13} />}
                </button>
              ))}
            </div>
          </div>
          {plugin.options?.map((opt) => (
            <Field key={opt.key} label={opt.label} id={'option-' + opt.key}>
              <select
                id={'option-' + opt.key}
                value={values[opt.key]}
                onChange={(e) => patch('options', { ...values, [opt.key]: e.target.value })}
              >
                {opt.choices.map((choice) => (
                  <option key={choice.value} value={choice.value}>
                    {choice.label}
                  </option>
                ))}
              </select>
              {opt.hint && <small>{opt.hint}</small>}
            </Field>
          ))}
          <div className="field-row">
            <Field label="设备名称" id="device-name">
              <input
                id="device-name"
                required
                maxLength={120}
                placeholder="例如：机房 PiKVM"
                value={draft.name}
                onChange={(e) => patch('name', e.target.value)}
              />
            </Field>
            <Field label="分组" id="device-group">
              <input
                id="device-group"
                list="device-groups"
                maxLength={80}
                placeholder="例如：机房设备"
                value={draft.group}
                onChange={(e) => patch('group', e.target.value)}
              />
              <datalist id="device-groups">
                {groups.map((g) => (
                  <option value={g} key={g} />
                ))}
              </datalist>
            </Field>
          </div>
          <Field label={link ? '访问地址' : '设备内网地址'} id="device-url">
            <input
              id="device-url"
              required
              type="url"
              placeholder="https://192.168.1.100"
              value={draft.upstreamUrl}
              onChange={(e) => patch('upstreamUrl', e.target.value)}
            />
          </Field>
          <Field label="访问子域名" id="device-slug">
            <div className="domain-input">
              <input
                id="device-slug"
                required
                pattern="[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                placeholder={plugin.id}
                value={draft.slug}
                onChange={(e) => patch('slug', e.target.value.toLowerCase())}
              />
              <span>.{domain}</span>
            </div>
            <small>
              {link
                ? '用作设备唯一标识；普通链接直接打开原地址。'
                : '此域名的 DNS、证书和反向代理需配置到 web-console。'}
            </small>
          </Field>
          {plugin.hint && <p className="modal-text">{plugin.hint}</p>}
          {auto && (
            <div className="credential-box">
              <div>
                <LockKeyhole size={16} />
                <strong>{plugin.secretLabel ? plugin.label + ' 管理中心' : '设备登录凭据'}</strong>
                <span>
                  {service.hasCredentials && service.type === draft.type ? '已保存 · 留空保留' : '加密保存'}
                </span>
              </div>
              <div className={plugin.secretLabel ? '' : 'field-row'}>
                {!plugin.secretLabel && (
                  <Field label="账号" id="device-user">
                    <input
                      id="device-user"
                      autoComplete="off"
                      maxLength={256}
                      placeholder={plugin.userPlaceholder ?? 'admin / root'}
                      readOnly={!!plugin.fixedUser}
                      value={plugin.fixedUser ?? username}
                      onChange={(e) => setUsername(e.target.value)}
                    />
                  </Field>
                )}
                <Field label={plugin.secretLabel ?? '密码'} id="device-password">
                  <input
                    id="device-password"
                    type="password"
                    autoComplete="new-password"
                    maxLength={4096}
                    placeholder={
                      service.hasCredentials && draft.type === service.type
                        ? '已保存，不回显'
                        : '输入' + (plugin.secretLabel ?? '设备原有密码')
                    }
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </Field>
              </div>
              <small>不修改设备原来的登录方式。未保存凭据时仍可手动登录。</small>
            </div>
          )}
          <Field label="备注" id="device-notes">
            <input
              id="device-notes"
              maxLength={2000}
              placeholder="帮助你记住这台设备的用途"
              value={draft.notes}
              onChange={(e) => patch('notes', e.target.value)}
            />
          </Field>
          {!link && (
            <>
              <button type="button" className="advanced-toggle" onClick={() => setAdvanced(!advanced)}>
                <Settings2 size={14} />
                {advanced ? '收起高级配置' : '高级配置：入口路径与可信证书'}
              </button>
              {advanced && (
                <>
                  <Field label="入口路径" id="device-entry">
                    <input
                      id="device-entry"
                      placeholder={plugin.entry}
                      value={draft.entryPath}
                      onChange={(e) => patch('entryPath', e.target.value)}
                    />
                  </Field>
                  <Field label="证书验证方式" id="device-tls-mode">
                    <select
                      id="device-tls-mode"
                      value={tlsMode}
                      onChange={(e) => {
                        setTlsMode(e.target.value)
                        patch('trustedCa', '')
                        patch('certificatePin', '')
                        patch('ignoreCertificateTime', false)
                      }}
                    >
                      <option value="ca">默认校验 / 信任 CA 证书</option>
                      <option value="pin">固定设备证书 SHA-256 指纹</option>
                    </select>
                  </Field>
                  {tlsMode === 'pin' ? (
                    <>
                      <Field label="设备证书 SHA-256 指纹" id="device-pin">
                        <input
                          id="device-pin"
                          required
                          maxLength={95}
                          placeholder="64 位十六进制指纹"
                          value={draft.certificatePin ?? ''}
                          onChange={(e) => patch('certificatePin', e.target.value)}
                        />
                        <small>仅接受此证书，适合没有 SAN 的自签名设备。证书更换后需重新核对指纹。</small>
                      </Field>
                      <div className="field">
                        <label className="checkbox-field" htmlFor="device-ignore-certificate-time">
                          <input
                            id="device-ignore-certificate-time"
                            type="checkbox"
                            checked={draft.ignoreCertificateTime ?? false}
                            onChange={(e) => patch('ignoreCertificateTime', e.target.checked)}
                          />
                          忽略证书有效期
                        </label>
                        <small>允许已过期或尚未生效的证书，仍须匹配上方 SHA-256 指纹。</small>
                      </div>
                    </>
                  ) : (
                    <Field label="可信 CA / 设备证书（PEM）" id="device-ca">
                      <textarea
                        id="device-ca"
                        rows={5}
                        placeholder="-----BEGIN CERTIFICATE-----"
                        value={draft.trustedCa ?? ''}
                        onChange={(e) => patch('trustedCa', e.target.value)}
                      />
                      <small>保持 TLS 校验。自签名设备需导入证书，并确保设备地址匹配证书名称或 IP。</small>
                    </Field>
                  )}
                </>
              )}
            </>
          )}
          {error && (
            <div className="form-error" role="alert">
              {error}
            </div>
          )}
        </div>
        <div className="modal-actions">
          <button type="button" className="button secondary" disabled={busy} onClick={close}>
            取消
          </button>
          <button className="button primary" disabled={busy}>
            {busy ? <LoaderCircle size={16} className="spin" /> : <Check size={16} />}
            {busy ? '正在保存…' : '保存设备'}
          </button>
        </div>
      </form>
    </Modal>
  )
}
function Field({ label, id, children }: { label: string; id: string; children: React.ReactNode }) {
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children}
    </div>
  )
}

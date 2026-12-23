import { CircuitBoard, Link2, LockKeyhole, Monitor, Server } from 'lucide-react'

export type DevicePlugin = {
  id: string
  label: string
  mode: 'auto' | 'manual' | 'link'
  icon: string
  entry: string
  description?: string
  hint?: string
  fixedUser?: string
  userPlaceholder?: string
  secretLabel?: string
  noUserColon?: boolean
  options?: {
    key: string
    label: string
    hint?: string
    choices: { value: string; label: string }[]
  }[]
}

export type Service = {
  id: string
  name: string
  slug: string
  type: string
  upstreamUrl: string
  entryPath: string
  group: string
  notes: string
  trustedCa?: string
  certificatePin?: string
  ignoreCertificateTime?: boolean
  hasCredentials: boolean
  options?: Record<string, string>
  tplinkProtocol?: string
}

const icons = new Map([
  ['monitor', Monitor],
  ['network', CircuitBoard],
  ['server', Server],
  ['lock', LockKeyhole],
  ['link', Link2],
])

export function DeviceIcon({ plugin }: { plugin?: DevicePlugin }) {
  const Icon = icons.get(plugin?.icon ?? '') ?? Link2
  return <Icon size={23} />
}

// Keep the old TP-Link wire field compatible with previous API clients.
// All new public settings use options and are checked by the backend.
export function optionValues(plugin: DevicePlugin, service: Service) {
  return Object.fromEntries(
    (plugin.options ?? []).map((option) => {
      const legacy = option.key === 'tplink-protocol' ? service.tplinkProtocol : undefined
      return [option.key, service.options?.[option.key] ?? legacy ?? option.choices[0].value]
    }),
  )
}

export function withOptions(plugin: DevicePlugin, service: Service): Service {
  const { 'tplink-protocol': tplinkProtocol, ...options } = optionValues(plugin, service)
  return { ...service, tplinkProtocol, options: Object.keys(options).length ? options : undefined }
}

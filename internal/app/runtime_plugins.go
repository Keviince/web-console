package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
)

const runtimePluginLimit = 64

// Each store publishes complete immutable snapshots. A request that is already
// proxying a stream never holds a registry lock.
type pluginSnapshot struct {
	active    pluginRegistry
	installed map[string]installedPlugin
}

type installedPlugin struct {
	Manifest pluginManifest `json:"manifest"`
	Enabled  bool           `json:"enabled"`
	Revision string         `json:"revision"`
}

func (s *Store) registry() pluginRegistry { return s.runtime.Load().active }

func (s *Store) loadPlugins() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS device_plugins (
        id TEXT PRIMARY KEY, manifest BLOB NOT NULL, enabled INTEGER NOT NULL,
        revision TEXT NOT NULL)`); err != nil {
		return err
	}
	if err := s.seedDevices(); err != nil {
		return err
	}
	rows, err := s.db.Query("SELECT id, manifest, enabled, revision FROM device_plugins")
	if err != nil {
		return err
	}
	defer rows.Close()
	snapshot := &pluginSnapshot{active: maps.Clone(builtins), installed: map[string]installedPlugin{}}
	for rows.Next() {
		var id string
		var raw []byte
		var item installedPlugin
		if err := rows.Scan(&id, &raw, &item.Enabled, &item.Revision); err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &item.Manifest); err != nil || item.Manifest.ID != id {
			return fmt.Errorf("插件配置损坏 %q", id)
		}
		p, err := item.Manifest.compile()
		if err != nil {
			return fmt.Errorf("无法加载插件 %q: %w", id, err)
		}
		snapshot.installed[id] = item
		if item.Enabled {
			snapshot.active[id] = p
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.runtime.Store(snapshot)
	return nil
}

func (a *App) runtimePluginAPI(w http.ResponseWriter, r *http.Request) {
	const root = "/api/runtime-plugins"
	w.Header().Set("Cache-Control", "no-store")
	collection := r.URL.Path == root
	id := strings.TrimPrefix(r.URL.Path, root+"/")
	if id == "defaults" && r.Method == "GET" {
		jsonReply(w, 200, deviceDefaults)
		return
	}
	if collection && r.Method == "GET" {
		items := a.store.runtime.Load().installed
		list := make([]installedPlugin, 0, len(items))
		for _, key := range slices.Sorted(maps.Keys(items)) {
			list = append(list, items[key])
		}
		jsonReply(w, 200, list)
		return
	}
	if id == "preview" && r.Method == "POST" {
		var m pluginManifest
		if !decode(w, r, &m) {
			return
		}
		if _, err := m.compile(); err != nil {
			jsonError(w, 400, err.Error())
			return
		}
		jsonReply(w, 200, m)
		return
	}
	var item installedPlugin
	var state struct {
		Enabled *bool `json:"enabled"`
	}
	switch {
	case collection && r.Method == "POST", !collection && r.Method == "PUT":
		if !decode(w, r, &item.Manifest) {
			return
		}
		if collection {
			id = item.Manifest.ID
		} else if id != item.Manifest.ID {
			jsonError(w, 400, "更新时不能更改插件 ID")
			return
		}
	case !collection && r.Method == "PATCH":
		if !decode(w, r, &state) {
			return
		}
		if state.Enabled == nil {
			jsonError(w, 400, "请选择插件启用状态")
			return
		}
	case !collection && r.Method == "DELETE":
	default:
		jsonError(w, 405, "不支持的插件操作")
		return
	}
	if !pluginKey.MatchString(id) || builtins[id] != nil {
		jsonError(w, 400, "插件 ID 无效或与内置插件冲突")
		return
	}
	a.configMu.Lock()
	defer a.configMu.Unlock()
	current := a.store.runtime.Load()
	previous, exists := current.installed[id]
	if collection {
		if exists {
			jsonError(w, 409, "此插件已安装，请确认后更新")
			return
		}
		count := 0
		for key := range current.installed {
			if customID(key) {
				count++
			}
		}
		if customID(id) && count >= runtimePluginLimit {
			jsonError(w, 409, "已达到 64 个上传插件的上限")
			return
		}
		item.Enabled = true
	} else {
		if !exists {
			jsonError(w, 404, "未找到此上传插件")
			return
		}
		if r.URL.Query().Get("revision") != previous.Revision {
			jsonError(w, 409, "插件状态已变化，请重新打开插件管理")
			return
		}
		if r.Method == "PUT" {
			item.Enabled = previous.Enabled
		} else {
			item = previous
		}
		if state.Enabled != nil {
			item.Enabled = *state.Enabled
		}
	}
	deleting := r.Method == "DELETE"
	next := &pluginSnapshot{active: maps.Clone(current.active), installed: maps.Clone(current.installed)}
	delete(next.active, id)
	delete(next.installed, id)
	if !deleting {
		var p *devicePlugin
		var err error
		if r.Method == "POST" || r.Method == "PUT" || item.Enabled {
			p, err = item.Manifest.validateUpload()
		} else {
			p, err = item.Manifest.compile()
		}
		if err != nil {
			jsonError(w, 400, err.Error())
			return
		}
		item.Revision = token()
		next.installed[id] = item
		if item.Enabled {
			next.active[id] = p
		}
	}
	services, err := a.store.List(r.Context())
	if err != nil {
		jsonError(w, 500, "无法检查插件关联的设备")
		return
	}
	// Allow a reviewed code-only update to keep its bindings. The endpoints,
	// encoding, session mechanism and fixed user must still match.
	prior := previous.Manifest.Auth
	if r.Method == "PUT" && prior.Type == "lua" && r.URL.Query().Get("confirmScript") == "true" {
		prior.Script = item.Manifest.Auth.Script
	}
	var affected []string
	for _, s := range services {
		if s.Type != id {
			continue
		}
		if deleting {
			jsonError(w, 409, "仍有设备使用此插件，请先更换设备类型或删除关联设备")
			return
		}
		// A new definition must never silently inherit credentials for a
		// different authentication flow or a newly chosen login endpoint.
		if !exists || prior != item.Manifest.Auth || previous.Manifest.FixedUser != item.Manifest.FixedUser ||
			!reflect.DeepEqual(previous.Manifest.Protocol, item.Manifest.Protocol) {
			jsonError(w, 409, "已关联设备的插件不能改写认证规则。请使用新 ID 安装，再编辑设备并重新输入凭据")
			return
		}
		affected = append(affected, s.ID)
	}

	if deleting {
		_, err = a.store.db.ExecContext(r.Context(), "DELETE FROM device_plugins WHERE id=?", id)
	} else {
		data, _ := json.Marshal(item.Manifest)
		_, err = a.store.db.ExecContext(r.Context(), `INSERT INTO device_plugins(id,manifest,enabled,revision)
          VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET
          manifest=excluded.manifest,enabled=excluded.enabled,revision=excluded.revision`, id, data, item.Enabled, item.Revision)
	}
	if err != nil {
		jsonError(w, 500, "插件保存失败，原配置未变更")
		return
	}
	a.store.runtime.Store(next)
	for _, serviceID := range affected {
		a.sessions.revokeDevice(serviceID)
		a.dropProxyTransport(serviceID)
	}
	a.log.Info("device plugin changed", "plugin", id, "operation", r.Method, "devices", len(affected))
	if deleting {
		jsonReply(w, 200, map[string]bool{"ok": true})
		return
	}
	code := 200
	if collection {
		code = 201
	}
	jsonReply(w, code, item)
}

func (m pluginManifest) validateUpload() (*devicePlugin, error) {
	p, err := m.compile()
	if err == nil && m.SchemaVersion == 2 {
		var hooks any
		hooks, err = m.Auth.runModule(true, "")
		if err == nil {
			for _, name := range m.Protocol.Hooks {
				if !hooks.(map[string]bool)[name] {
					return nil, errors.New("缺少声明的 Lua 函数 " + name)
				}
			}
		}
	} else if err == nil && m.Auth.Type == "lua" {
		_, err = m.Auth.runScript("")
	}
	return p, err
}

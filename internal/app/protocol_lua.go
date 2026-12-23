package app

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode/utf8"

	lua "github.com/arnodel/golua/runtime"
)

// Only plain values may cross the interpreter boundary. In particular,
// never pass a client, a cookie jar or a network callback to Lua.
type protocolAction struct {
	Key      string         `json:"key,omitempty"`
	Op       string         `json:"op"`
	Route    string         `json:"route,omitempty"`
	Fields   map[string]any `json:"fields,omitempty"`
	Token    string         `json:"token,omitempty"`
	User     string         `json:"user,omitempty"`
	CSRF     string         `json:"csrf,omitempty"`
	Location string         `json:"location,omitempty"`
	Retry    float64        `json:"retry,omitempty"`
}

func bindPredicates(vm *lua.Runtime, env *lua.Table) {
	for name, test := range map[string]func(string, string) bool{"contains": strings.Contains, "starts": strings.HasPrefix, "ends": strings.HasSuffix} {
		fn := vm.SetEnvGoFunc(env, name, func(t *lua.Thread, c *lua.GoCont) (lua.Cont, error) {
			if c.NArgs() != 2 {
				return nil, errLuaRun
			}
			a, ok := c.Arg(0).TryString()
			b, valid := c.Arg(1).TryString()
			if !ok || !valid {
				return nil, errLuaRun
			}
			t.RequireCPU(uint64(10 + len(a) + len(b)))
			return c.PushingNext1(t.Runtime, lua.BoolValue(test(a, b))), nil
		}, 2, false)
		fn.SolemnlyDeclareCompliance(luaFlags)
	}
}

func decodeAction(v lua.Value) (protocolAction, error) {
	var a protocolAction
	remaining := 64
	size := 64 << 10
	var copyValue func(lua.Value, int) (any, error)
	copyValue = func(value lua.Value, depth int) (any, error) {
		remaining--
		if depth > 6 || remaining < 0 {
			return nil, errLuaRun
		}
		if s, ok := value.TryString(); ok {
			size -= len(s)
			if size < 0 || !utf8.ValidString(s) {
				return nil, errLuaRun
			}
			return s, nil
		}
		if b, ok := value.TryBool(); ok {
			return b, nil
		}
		if n, ok := value.TryInt(); ok {
			return n, nil
		}
		if n, ok := value.TryFloat(); ok {
			return n, nil
		}
		table, ok := value.TryTable()
		if !ok {
			return nil, errLuaRun
		}
		fields := map[string]any{}
		key := lua.NilValue
		for {
			k, item, valid := table.Next(key)
			if !valid {
				return nil, errLuaRun
			}
			if k.IsNil() {
				break
			}
			name, ok := k.TryString()
			if !ok || !recipeField.MatchString(name) {
				return nil, errLuaRun
			}
			x, err := copyValue(item, depth+1)
			if err != nil {
				return nil, err
			}
			fields[name] = x
			key = k
		}
		return fields, nil
	}
	data, err := copyValue(v, 0)
	if err != nil {
		return a, err
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return a, errLuaRun
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&a) != nil || a.Op == "" {
		return a, errLuaRun
	}
	return a, nil
}

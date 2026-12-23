package app

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	lua "github.com/arnodel/golua/runtime"
)

var (
	luaSlots       = make(chan struct{}, 4)
	errLuaRun      = errors.New("插件脚本执行失败，请检查代码、返回值和资源限制")
	errLuaQuota    = errors.New("插件脚本超出运行资源限制")
	errLuaContract = errors.New("脚本须返回函数表，包含 login、check，使用 Bearer 时还需 token")
)

const luaFlags = lua.ComplyCpuSafe | lua.ComplyMemSafe | lua.ComplyIoSafe | lua.ComplyTimeSafe

// No standard libraries, modules, userdata, Go reflection or host handles.
// Helpers take one bounded string and return a string. Charge their work to
// the current Lua context before allocating Go buffers.
func bindTransform(vm *lua.Runtime, env *lua.Table, name string, transform func(string) string) {
	fn := vm.SetEnvGoFunc(env, name, func(t *lua.Thread, c *lua.GoCont) (lua.Cont, error) {
		if c.NArgs() != 1 {
			return nil, errLuaRun
		}
		input, ok := c.Arg(0).TryString()
		if !ok || len(input) > 8192 {
			return nil, errLuaRun
		}
		t.RequireCPU(uint64(100 + len(input)))
		t.RequireBytes(256 + len(input)*5)
		return c.PushingNext1(t.Runtime, lua.StringValue(transform(input))), nil
	}, 1, false)
	fn.SolemnlyDeclareCompliance(luaFlags)
}

// Every invocation gets a fresh VM. Never log or return Lua errors: a script
// can include a credential in its error message or traceback.
func (a loginRecipe) runScript(stage string, args ...any) (out any, err error) {
	return a.runModule(false, stage, args...)
}
func (a loginRecipe) runModule(v2 bool, stage string, args ...any) (out any, err error) {
	if !lua.QuotasAvailable || len(a.Script) == 0 || len(a.Script) > 16<<10 || strings.ContainsRune(a.Script, 0) {
		return nil, errors.New("Lua 需要启用资源限制，脚本须为 1 至 16384 字节的文本")
	}
	select {
	case luaSlots <- struct{}{}:
		defer func() { <-luaSlots }()
	case <-time.After(2 * time.Second):
		return nil, errors.New("插件脚本繁忙，请稍后重试")
	}
	defer func() {
		if recover() != nil {
			out = nil
			err = errLuaRun
		}
	}()
	limits := lua.RuntimeContextDef{
		HardLimits:    lua.RuntimeResources{Cpu: 250000, Memory: 2 << 20, Millis: 100},
		RequiredFlags: luaFlags,
	}
	status, runErr := lua.DoInContext(func(vm *lua.Runtime) error {
		env := vm.NewTable()
		bindTransform(vm, env, "sha256", func(s string) string {
			sum := sha256.Sum256([]byte(s))
			return hex.EncodeToString(sum[:])
		})
		bindTransform(vm, env, "base64", func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) })
		if v2 {
			bindPredicates(vm, env)
		}
		chunk, compileErr := vm.CompileAndLoadLuaChunk("plugin", []byte(a.Script), lua.TableValue(env))
		if compileErr != nil {
			return errLuaRun
		}
		module, callErr := lua.Call1(vm.MainThread(), lua.FunctionValue(chunk))
		if callErr != nil {
			return errLuaRun
		}
		table, ok := module.TryTable()
		if !ok {
			return errLuaContract
		}
		required := []string{"login", "check", "token"}
		if v2 {
			required = []string{"login", "check", "logout", "expired"}
		}
		for _, name := range required {
			if name == "token" && a.SessionCookie != "" {
				continue
			}
			if _, ok := table.Get(lua.StringValue(name)).TryClosure(); !ok {
				return errLuaContract
			}
		}
		// Check the module shape without credentials or network on upload.
		if stage == "" {
			if v2 {
				available := map[string]bool{}
				for _, name := range []string{"before_request", "after_response", "bootstrap", "detect"} {
					_, available[name] = table.Get(lua.StringValue(name)).TryClosure()
				}
				out = available
			}
			return nil
		}
		inputs := make([]lua.Value, 0, len(args))
		for _, arg := range args {
			input, err := scriptInput(vm, arg, 0)
			if err != nil {
				return err
			}
			inputs = append(inputs, input)
		}
		value, callErr := lua.Call1(vm.MainThread(), table.Get(lua.StringValue(stage)), inputs...)
		if callErr != nil {
			return errLuaRun
		}
		if v2 {
			if stage == "expired" {
				b, ok := value.TryBool()
				if !ok {
					return errLuaRun
				}
				out = b
				return nil
			}
			result, err := decodeAction(value)
			if err != nil {
				return err
			}
			out = result
			return nil
		}
		switch stage {
		case "login":
			fields, fieldErr := scriptFields(value)
			if fieldErr != nil {
				return fieldErr
			}
			out = fields
		case "token":
			token, ok := value.TryString()
			if !ok || len(token) > 2048 || token == "" {
				return errLogin
			}
			out = token
		case "check":
			valid, ok := value.TryBool()
			if !ok {
				return errLuaRun
			}
			out = valid
		default:
			return errLuaRun
		}
		return nil
	}, limits, io.Discard)
	if status == nil || status.Status() == lua.StatusKilled {
		return nil, errLuaQuota
	}
	if runErr == errLuaContract && v2 {
		return nil, errors.New("协议脚本必须提供 login、check、expired 和 logout 函数")
	}
	if runErr != nil || status.Status() != lua.StatusDone {
		switch runErr {
		case errLuaContract, errLogin:
			return nil, runErr
		}
		return nil, errLuaRun
	}
	return out, nil
}

// Values are copied out of bounded JSON responses. No Go object is exposed.
func scriptInput(vm *lua.Runtime, data any, depth int) (lua.Value, error) {
	if depth > 12 {
		return lua.NilValue, errLuaRun
	}
	vm.RequireCPU(10)
	switch v := data.(type) {
	case nil:
		return lua.NilValue, nil
	case string:
		vm.RequireBytes(len(v))
		return lua.StringValue(v), nil
	case bool:
		return lua.BoolValue(v), nil
	case int:
		return lua.IntValue(int64(v)), nil
	case float64:
		if float64(int64(v)) == v {
			return lua.IntValue(int64(v)), nil
		}
		return lua.FloatValue(v), nil
	case map[string]any:
		table := vm.NewTable()
		for k, child := range v {
			vm.RequireBytes(len(k))
			value, err := scriptInput(vm, child, depth+1)
			if err != nil {
				return lua.NilValue, err
			}
			vm.SetEnv(table, k, value)
		}
		return lua.TableValue(table), nil
	case []any:
		table := vm.NewTable()
		for i, child := range v {
			value, err := scriptInput(vm, child, depth+1)
			if err != nil {
				return lua.NilValue, err
			}
			vm.SetTable(table, lua.IntValue(int64(i+1)), value)
		}
		return lua.TableValue(table), nil
	}
	return lua.NilValue, errLuaRun
}

func scriptFields(value lua.Value) (map[string]string, error) {
	table, ok := value.TryTable()
	if !ok {
		return nil, errLuaRun
	}
	fields := map[string]string{}
	key := lua.NilValue
	size := 0
	for {
		k, v, valid := table.Next(key)
		if !valid {
			return nil, errLuaRun
		}
		if k.IsNil() {
			break
		}
		name, ok := k.TryString()
		if !ok || !recipeField.MatchString(name) || len(fields) >= 24 {
			return nil, errLuaRun
		}
		field, ok := v.TryString()
		size += len(field)
		if !ok || size > 16<<10 || !utf8.ValidString(field) {
			return nil, errLuaRun
		}
		fields[name] = field
		key = k
	}
	if len(fields) == 0 {
		return nil, errLuaRun
	}
	return fields, nil
}

--[[
{
  "schemaVersion": 2,
  "id": "xiaomi",
  "version": "1.0.0",
  "label": "小米路由器",
  "icon": "network",
  "entry": "/cgi-bin/luci/;stok=webconsole-session/web/home",
  "description": "网络与路由配置管理",
  "fixedUser": "admin",
  "auth": {
    "type": "lua"
  },
  "protocol": {
    "bridge": "luci-stok",
    "order": 90,
    "routes": {
      "page": "/cgi-bin/luci/web",
      "login": "/cgi-bin/luci/api/xqsystem/login",
      "check": "/api/xqsystem/status"
    }
  }
}
]]
return {
  login = function(last, r, user)
    if user ~= "admin" then return {op="account"} end
    if last == "" then return {op="mi-challenge", route="page"} end
    if last == "page" then
      return {op="form", fields={username=user, password=r.password, logtype="2", nonce=r.nonce}}
    end
    if r.status == 429 then return {op="limited"} end
    if r.status ~= 200 then return {op="denied"} end
    if not r.json or not r.json.code then return {op="protocol"} end
    if r.json.code ~= 0 then return {op="denied"} end
    return {op="ok", token=r.json.token, location=r.json.url}
  end,
  check = function(last, r)
    if last == "" then return {op="get"} end
    local code = r.json and r.json.code
    if r.status == 401 or code == 401 or code == 403 then return {op="expired"} end
    if r.status ~= 200 or code ~= 0 then return {op="protocol"} end
    return {op="ok"}
  end,
  expired = function(r) return r.status == 401 or r.code == "401" or r.code == "403" end,
  logout = function() return {op="ok"} end
}

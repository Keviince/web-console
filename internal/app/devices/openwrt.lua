--[[
{
  "schemaVersion": 2,
  "id": "openwrt",
  "version": "1.0.0",
  "label": "OpenWrt",
  "icon": "network",
  "entry": "/cgi-bin/luci/",
  "description": "网络与路由配置管理",
  "auth": {
    "type": "lua"
  },
  "protocol": {
    "bridge": "cookies",
    "order": 50,
    "routes": {
      "login": "/cgi-bin/luci/",
      "check": "/cgi-bin/luci/",
      "logout": "/cgi-bin/luci/admin/logout"
    }
  }
}
]]
-- Parse hidden inputs and verify the resolved form action on the host.
return {
  login = function(last, r, user, password)
    if last == "" then return {op="read-form"} end
    if last == "read-form" then
      if r.challenge then return {op="interactive"} end
      if not r.found then return {op="protocol"} end
      return {op="html-form", fields={luci_username=user, luci_password=password}}
    end
    if r.status ~= 200 or r.loginRequired then return {op="denied"} end
    return {op="verify"}
  end,
  check = function(last, r)
    if last == "" then return {op="form-check"} end
    if r.status == 401 or r.loginRequired or r.found then return {op="expired"} end
    if r.status ~= 200 then return {op="protocol"} end
    return {op="ok"}
  end,
  expired = function(r) return r.status == 401 or r.loginRequired end,
  logout = function() return {op="get"} end
}

--[[
{
  "schemaVersion": 2,
  "id": "esxi",
  "version": "1.0.0",
  "label": "ESXi",
  "icon": "server",
  "entry": "/ui/",
  "description": "虚拟机与主机管理",
  "auth": {
    "type": "lua"
  },
  "protocol": {
    "bridge": "vim-soap",
    "order": 70,
    "routes": {
      "login": "/sdk/vimServiceVersions.xml",
      "check": "/sdk"
    }
  }
}
]]
-- The host encodes XML and keeps SOAP session references server-side.
return {
  login = function(last, r, user, password)
    if last == "" then return {op="soap-version"} end
    if last == "soap-version" and r.version then return {op="soap-discover"} end
    if last == "soap-discover" and r.ready then
      return {op="soap-login",fields={userName=user, password=password, locale="en_US"}}
    end
    if last == "login" and r.user then return {op="ok"} end
    return {op="protocol"}
  end,
  check = function(last,r)
    if last == "" then return {op="soap-check"} end
    if r.active then return {op="ok"} end
    return {op="expired"}
  end,
  expired = function(r) return r.status == 401 or r.soapExpired == true end,
  logout = function() return {op="soap-logout"} end
}

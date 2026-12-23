--[[
{
  "schemaVersion": 2,
  "id": "pve",
  "version": "1.0.0",
  "label": "PVE",
  "icon": "server",
  "entry": "/",
  "description": "虚拟机与主机管理",
  "auth": {
    "type": "lua"
  },
  "protocol": {
    "bridge": "pve-ticket",
    "order": 60,
    "routes": {
      "login": "/api2/json/access/ticket",
      "check": "/api2/json/access/permissions"
    },
    "userPlaceholder": "root@pam / user@pve"
  }
}
]]
return {
  login = function(last, r, user, password)
    if not contains(user,"@") then user=user.."@pam" end
    if last == "" then return {op="form", fields={username=user, password=password, ["new-format"]="1"}} end
    if r.status == 429 then return {op="limited"} end
    if r.status ~= 200 then return {op="denied"} end
    local data = r.json and r.json.data
    if not data or not data.ticket then return {op="protocol"} end
    if starts(data.ticket,"PVE:!tfa!") or starts(data.ticket,"PVE:tfa!") then return {op="interactive"} end
    if data.username ~= user then return {op="protocol"} end
    return {op="ok",token=data.ticket, user=user,csrf=data.CSRFPreventionToken}
  end,
  check = function(last, r)
    if last == "" then return {op="get"} end
    if r.status == 401 then return {op="expired"} end
    if r.status ~= 200 then return {op="protocol"} end
    return {op="ok"}
  end,
  expired = function(r) return r.status == 401 end,
  logout = function() return {op="ok"} end
}

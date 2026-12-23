--[[
{
  "schemaVersion": 2,
  "id": "nanokvm",
  "version": "1.0.0",
  "label": "NanoKVM",
  "icon": "monitor",
  "entry": "/#/",
  "description": "远程画面与键鼠控制",
  "auth": {
    "type": "lua"
  },
  "protocol": {
    "bridge": "jwt-cookie",
    "order": 20,
    "routes": {
      "mode": "/api/auth/login/2fa-direct",
      "login": "/api/auth/login",
      "check": "/api/auth/account"
    }
  }
}
]]
return {
  login = function(last, r, user, password)
    if last == "" then return {op="get", route="mode"} end
    local j = r.json
    if r.status == 429 then return {op="limited"} end
    if last == "mode" then
      if r.status ~= 404 then
        if r.status ~= 200 or not j or j.code ~= 0 or not j.data then return {op="protocol"} end
        if j.data.enabled then return {op="interactive"} end
      end
      return {op="json", fields={username=user, password=password}}
    end
    if r.status ~= 200 then return {op="denied"} end
    if not j or not j.code then return {op="protocol"} end
    local d = j.data or {}
    if d.rateLimited or j.code == -4 or j.code == -5 then return {op="limited", retry=d.retryAfter} end
    if j.code ~= 0 then return {op="denied"} end
    if d.requires2FA or (d.challenge and d.challenge ~= "") then return {op="interactive"} end
    if r.issued then return {op="verify"} end
    return {op="verify", token=d.token}
  end,
  check = function(last, r)
    if last == "" then return {op="get"} end
    if r.status == 401 then return {op="expired"} end
    if r.status ~= 200 or not r.json or not r.json.code then return {op="protocol"} end
    local name = r.json.data and r.json.data.username
    if r.json.code ~= 0 or not name or name == "" then return {op="expired"} end
    return {op="ok"}
  end,
  expired = function(r) return r.status == 401 end,
  -- Do not rotate a global JWT secret belonging to other sessions.
  logout = function() return {op="ok"} end
}

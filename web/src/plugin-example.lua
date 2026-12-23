--[[
{
  "schemaVersion": 1,
  "id": "custom-challenge-panel",
  "version": "1.0.0",
  "label": "Challenge Panel",
  "icon": "server",
  "entry": "/admin/",
  "auth": {
    "type": "lua",
    "encoding": "json",
    "challengePath": "/api/challenge",
    "loginPath": "/api/login",
    "checkPath": "/api/me"
  }
}
]]
-- Example only. Match the fields and proof to your device's protocol.
return {
  login = function(user, password, challenge)
    return {
      account = user,
      nonce = challenge.nonce,
      proof = sha256(challenge.nonce .. ":" .. password)
    }
  end,
  token = function(response)
    if response.ok then return response.session.access end
  end,
  check = function(response)
    return response.authenticated == true
  end
}

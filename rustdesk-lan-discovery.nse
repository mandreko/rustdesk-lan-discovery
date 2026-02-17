local nmap   = require "nmap"
local stdnse = require "stdnse"
local string = require "string"

description = [[
Detects RustDesk remote desktop hosts on the local network using the
unauthenticated LAN discovery protocol on UDP port 21119.  Sends a
protobuf-encoded <code>PeerDiscovery</code> ping and parses the pong
response, exposing the RustDesk device ID, machine hostname, currently
active OS username, operating system platform, and MAC address — all without
any authentication or prior knowledge of the target.

Demonstrates CWE-306 (Missing Authentication for Critical Function) in the
RustDesk <code>enable-lan-discovery</code> feature, which is enabled by
default.

An optional TCP probe on port 21118 (<code>rustdesk-lan-discovery.tcp</code>)
retrieves the exact software version and install state for hosts that have no
password configured.  This probe is disabled by default because it triggers a
visible incoming-connection notification on the target machine, and it only
returns data when the target has no password set.
]]

---
-- @usage
-- sudo nmap -sU -p 21119 --script rustdesk-lan-discovery <target>
--
-- @usage
-- sudo nmap -sU -p 21119 --script rustdesk-lan-discovery 192.168.1.0/24
--
-- @usage
-- sudo nmap -sU -p 21119 --script rustdesk-lan-discovery \
--   --script-args rustdesk-lan-discovery.force=1 192.168.1.0/24
--
-- @args rustdesk-lan-discovery.force  Probe every host regardless of UDP
--       port state.  Useful when nmap reports all UDP ports as
--       <code>open|filtered</code> and no response would otherwise be
--       attempted.
--
-- @args rustdesk-lan-discovery.tcp  Enable a secondary TCP probe on port
--       21118.  WARNING: this causes RustDesk to display a visible
--       incoming-connection notification on the target.  Only returns
--       additional data for hosts with no password configured.
--
-- @output
-- PORT      STATE SERVICE
-- 21119/udp open  unknown
-- | rustdesk-lan-discovery:
-- |   RustDesk ID: 329796687
-- |   Hostname: matthews-macbook-pro.local
-- |   Username: mandreko
-- |   Platform: Mac OS
-- |_  MAC: aa:bb:cc:dd:ee:ff
--
-- @output
-- -- With --script-args rustdesk-lan-discovery.tcp=1 on a password-free host:
-- PORT      STATE SERVICE
-- 21119/udp open  unknown
-- | rustdesk-lan-discovery:
-- |   RustDesk ID: 123456789
-- |   Hostname: dev-server
-- |   Username: ubuntu
-- |   Platform: Linux
-- |   MAC: aa:bb:cc:dd:ee:ff
-- |   Version: 1.4.5
-- |   Installed: yes
-- |_  Display: Wayland
--

author     = "Matt Andreko"
license    = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

-- Trigger on UDP/21119 in any scannable state.
-- Users running -sU will see open|filtered until our probe elicits a reply.
portrule = function(host, port)
  if port.protocol ~= "udp" or port.number ~= 21119 then
    return false
  end
  local force = stdnse.get_script_args(SCRIPT_NAME .. ".force")
  if force then return true end
  return port.state == "open" or port.state == "open|filtered"
end

-- ─── Minimal proto3 codec (Lua 5.3 bitwise operators) ────────────────────────

local pb = {}

-- Encode n as a varint byte string.
function pb.enc_varint(n)
  local out = {}
  n = math.tointeger(n) or 0
  while n > 127 do
    table.insert(out, string.char((n & 0x7F) | 0x80))
    n = n >> 7
  end
  table.insert(out, string.char(n))
  return table.concat(out)
end

-- Encode a field tag: (field_number << 3) | wire_type.
-- wire_type: 0=varint  1=64-bit  2=length-delimited  5=32-bit
function pb.enc_tag(field_num, wire_type)
  return pb.enc_varint((field_num << 3) | wire_type)
end

-- Encode field_num as a length-delimited string field.
function pb.enc_string(field_num, value)
  return pb.enc_tag(field_num, 2) .. pb.enc_varint(#value) .. value
end

-- Encode field_num as a length-delimited embedded-message field.
function pb.enc_message(field_num, content)
  return pb.enc_tag(field_num, 2) .. pb.enc_varint(#content) .. content
end

-- Decode a varint starting at byte position pos inside data.
-- Returns (value, next_pos) or (nil, pos) on error.
function pb.dec_varint(data, pos)
  local result, shift = 0, 0
  while pos <= #data do
    local b = data:byte(pos)
    pos = pos + 1
    result = result | ((b & 0x7F) << shift)
    shift  = shift + 7
    if (b & 0x80) == 0 then
      return result, pos
    end
    if shift >= 64 then break end  -- safety: malformed varint
  end
  return nil, pos
end

-- Parse all protobuf fields from data.
-- Returns: table indexed by field_number, each entry is a list of
--   { wire_type = N, value = <integer or string> }
function pb.decode(data)
  local fields = {}
  local pos    = 1
  while pos <= #data do
    local tag, npos = pb.dec_varint(data, pos)
    if not tag then break end
    pos = npos

    local field_num = tag >> 3
    local wire_type = tag & 0x07
    local value

    if wire_type == 0 then
      value, pos = pb.dec_varint(data, pos)
      if not value then break end

    elseif wire_type == 2 then
      local len
      len, pos = pb.dec_varint(data, pos)
      if not len or pos + len - 1 > #data then break end
      value = data:sub(pos, pos + len - 1)
      pos   = pos + len

    elseif wire_type == 1 then
      if pos + 7 > #data then break end
      value = data:sub(pos, pos + 7)
      pos   = pos + 8

    elseif wire_type == 5 then
      if pos + 3 > #data then break end
      value = data:sub(pos, pos + 3)
      pos   = pos + 4

    else
      stdnse.debug2("Unknown wire_type %d at pos %d, aborting parse", wire_type, pos)
      break
    end

    if not fields[field_num] then fields[field_num] = {} end
    table.insert(fields[field_num], { wire_type = wire_type, value = value })
  end
  return fields
end

-- Return the first string value for field_num, or nil.
function pb.get_str(fields, field_num)
  local f = fields[field_num]
  if f and f[1] and f[1].wire_type == 2 then
    return f[1].value
  end
  return nil
end

-- ─── bytes_codec TCP framing (hbb_common/src/bytes_codec.rs) ─────────────────
--
-- Variable-length little-endian header.  Lower 2 bits of byte 0 encode the
-- header size: 0→1 byte, 1→2 bytes, 2→3 bytes, 3→4 bytes.
-- Payload length = (header_as_u32_LE) >> 2.

-- Wrap payload bytes with a bytes_codec frame header.
local function frame_encode(payload)
  local len = #payload
  if len <= 63 then
    -- 1-byte header: len fits in 6 bits
    return string.char(len << 2) .. payload
  elseif len <= 16383 then
    -- 2-byte header
    local v = (len << 2) | 0x01
    return string.char(v & 0xFF, (v >> 8) & 0xFF) .. payload
  elseif len <= 4194303 then
    -- 3-byte header
    local v = (len << 2) | 0x02
    return string.char(v & 0xFF, (v >> 8) & 0xFF, (v >> 16) & 0xFF) .. payload
  else
    -- 4-byte header
    local v = (len << 2) | 0x03
    return string.char(v & 0xFF, (v >> 8) & 0xFF,
                       (v >> 16) & 0xFF, (v >> 24) & 0xFF) .. payload
  end
end

-- Decode the first frame from a byte buffer.
-- Returns (payload_string, total_bytes_consumed) or (nil, nil).
local function frame_decode(buf)
  if #buf < 1 then return nil, nil end
  local b0   = buf:byte(1)
  local hlen = (b0 & 0x3) + 1          -- header is 1-4 bytes
  if #buf < hlen then return nil, nil end

  -- Reconstruct header integer (little-endian)
  local n = 0
  for i = 1, hlen do
    n = n | (buf:byte(i) << ((i - 1) * 8))
  end
  local plen = n >> 2                   -- actual payload length

  if #buf < hlen + plen then return nil, nil end
  return buf:sub(hlen + 1, hlen + plen), hlen + plen
end

-- ─── UDP protocol helpers ─────────────────────────────────────────────────────

-- Build RendezvousMessage { peer_discovery { cmd: "ping" } }
-- Field 22 = peer_discovery (embedded message); field 1 = cmd (string)
local PING_PAYLOAD = (function()
  local peer_discovery = pb.enc_string(1, "ping")
  return pb.enc_message(22, peer_discovery)
end)()

-- Parse raw UDP response bytes.
-- Returns { id, hostname, username, platform, mac } or nil.
local function parse_pong(data)
  local outer  = pb.decode(data)
  local pd_raw = pb.get_str(outer, 22)    -- field 22 = peer_discovery
  if not pd_raw then
    stdnse.debug1("No field 22 (peer_discovery) in response")
    return nil
  end

  local inner = pb.decode(pd_raw)
  local cmd   = pb.get_str(inner, 1)     -- field 1 = cmd
  if cmd ~= "pong" then
    stdnse.debug1("Expected cmd=pong, got: %s", tostring(cmd))
    return nil
  end

  return {
    mac      = pb.get_str(inner, 2) or "",   -- field 2
    id       = pb.get_str(inner, 3) or "",   -- field 3
    username = pb.get_str(inner, 4) or "",   -- field 4
    hostname = pb.get_str(inner, 5) or "",   -- field 5
    platform = pb.get_str(inner, 6) or "",   -- field 6
  }
end

-- ─── TCP probe helpers ────────────────────────────────────────────────────────

-- Pre-built framed LoginRequest with no credentials.
-- Message { login_request (field 7): LoginRequest {
--   my_id (4): "nmap", my_name (5): "nmap-probe", my_platform (13): "Linux"
-- }}
local LOGIN_REQUEST_FRAME = (function()
  local lr = pb.enc_string(4,  "nmap")
          .. pb.enc_string(5,  "nmap-probe")
          .. pb.enc_string(13, "Linux")
  return frame_encode(pb.enc_message(7, lr))
end)()

-- Extract a JSON boolean by key from a flat JSON object string.
-- Handles: "key":true, "key": false, whitespace variations.
-- Returns true, false, or nil (key absent / not a bool).
local function json_bool(str, key)
  -- %f[^a-z] is a Lua frontier pattern: matches the transition from a
  -- lowercase letter to a non-lowercase character, preventing partial matches
  -- against longer identifiers like "trueness".
  if str:match('"' .. key .. '"%s*:%s*true%f[^a-z]')  then return true  end
  if str:match('"' .. key .. '"%s*:%s*false%f[^a-z]') then return false end
  return nil
end

-- Connect to TCP/21118, send an anonymous LoginRequest, and attempt to parse
-- the LoginResponse for PeerInfo.  Returns a table on success, nil otherwise.
-- All errors (connection refused, timeout, TLS mismatch, wrong password) are
-- caught inside pcall and result in a silent nil return.
local function probe_tcp(host_ip)
  local ok, result = pcall(function()
    local sock = nmap.new_socket("tcp")
    sock:set_timeout(3000)

    local st, err = sock:connect(host_ip, 21118)
    if not st then
      stdnse.debug1("TCP 21118 connect failed: %s", tostring(err))
      sock:close()
      return nil
    end

    local ok2, err2 = sock:send(LOGIN_REQUEST_FRAME)
    if not ok2 then
      stdnse.debug1("TCP send failed: %s", tostring(err2))
      sock:close()
      return nil
    end

    -- Accumulate response bytes.  PeerInfo responses are typically < 1 KB;
    -- we read in short bursts and stop once we can decode a complete frame.
    local buf = ""
    for _ = 1, 16 do
      local ok3, chunk = sock:receive()
      if not ok3 then break end
      buf = buf .. chunk
      local payload, _ = frame_decode(buf)
      if payload then break end
    end
    sock:close()

    local payload, _ = frame_decode(buf)
    if not payload then
      stdnse.debug1("TCP: could not decode frame (%d bytes buffered)", #buf)
      return nil
    end

    -- Outer Message; field 8 = login_response (LoginResponse)
    local outer  = pb.decode(payload)
    local lr_raw = pb.get_str(outer, 8)
    if not lr_raw then
      stdnse.debug1("TCP: no login_response (field 8) in Message")
      return nil
    end

    -- LoginResponse; field 1 = error string, field 2 = peer_info (PeerInfo)
    local lr_fields = pb.decode(lr_raw)
    local pi_raw    = pb.get_str(lr_fields, 2)
    if not pi_raw then
      local errmsg = pb.get_str(lr_fields, 1) or "(none)"
      stdnse.debug1("TCP: no PeerInfo in LoginResponse (server error: %s)", errmsg)
      return nil
    end

    -- PeerInfo; field 7 = version, field 12 = platform_additions (JSON)
    local pi      = pb.decode(pi_raw)
    local version = pb.get_str(pi, 7)  or ""
    local pa_json = pb.get_str(pi, 12) or ""

    local info = {}
    if version ~= "" then
      info.version = version
    end

    if pa_json ~= "" then
      stdnse.debug2("TCP: platform_additions JSON: %s", pa_json)
      -- Booleans present only when true on most platforms, but we report
      -- false explicitly where the field is present to show it was checked.
      info.is_installed = json_bool(pa_json, "is_installed")
      info.is_wayland   = json_bool(pa_json, "is_wayland")
      info.is_headless  = json_bool(pa_json, "headless")
    end

    return info
  end)

  if ok then
    return result   -- may be nil if inner logic returned nil
  else
    stdnse.debug1("TCP probe error (pcall): %s", tostring(result))
    return nil
  end
end

-- ─── Main action ──────────────────────────────────────────────────────────────

action = function(host, port)
  -- ── Step 1: UDP LAN discovery ping ──────────────────────────────────────────
  local usock = nmap.new_socket("udp")
  usock:set_timeout(3000)

  stdnse.debug2("Sending RustDesk discovery ping to %s:%d", host.ip, port.number)

  local ok, err = usock:sendto(host.ip, port.number, PING_PAYLOAD)
  if not ok then
    stdnse.debug1("UDP sendto failed: %s", tostring(err))
    usock:close()
    return nil
  end

  local ok2, resp = usock:receive()
  usock:close()

  if not ok2 then
    stdnse.debug1("UDP: no response: %s", tostring(resp))
    return nil
  end

  -- Confirmed reply — mark port open.
  nmap.set_port_state(host, port, "open")

  local info = parse_pong(resp)
  if not info then
    return nil
  end

  local out = stdnse.output_table()

  -- RustDesk device ID is the primary identifier.
  out["RustDesk ID"] = info.id ~= "" and info.id or "(empty)"

  if info.hostname ~= "" then out["Hostname"] = info.hostname end
  if info.username ~= "" then out["Username"]  = info.username end
  if info.platform ~= "" then out["Platform"]  = info.platform end
  if info.mac      ~= "" then out["MAC"]       = info.mac      end

  -- ── Step 2: TCP probe on port 21118 (opt-in, disabled by default) ───────────
  -- Requires --script-args rustdesk-lan-discovery.tcp=1.
  -- WARNING: triggers a visible incoming-connection popup on the target and
  -- only returns data for hosts with no password set.
  local do_tcp = stdnse.get_script_args(SCRIPT_NAME .. ".tcp")
  if do_tcp then
    stdnse.debug2("Attempting TCP probe on %s:21118", host.ip)
    local tcp_info = probe_tcp(host.ip)
    if tcp_info then
      if tcp_info.version then
        out["Version"] = tcp_info.version
      end
      -- Only reported when the server returned PeerInfo (no-password hosts).
      if tcp_info.is_installed ~= nil then
        out["Installed"] = tcp_info.is_installed and "yes" or "no (portable)"
      end
      -- Linux-specific additions; only present when true.
      if tcp_info.is_wayland  then out["Display"] = "Wayland"  end
      if tcp_info.is_headless then out["Mode"]    = "headless" end
    else
      stdnse.debug1("TCP probe returned no data (expected for password-protected hosts)")
    end
  end

  return out
end

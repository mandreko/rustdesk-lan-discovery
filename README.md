# rustdesk-lan-discovery.nse

An Nmap NSE script that enumerates RustDesk remote desktop hosts on a local
network using the unauthenticated LAN discovery protocol (UDP/21119).

Written to demonstrate **CWE-306** (Missing Authentication for Critical
Function) in the RustDesk open-source remote desktop software.

## Background

RustDesk implements a LAN peer discovery mechanism in
[`src/lan.rs`](https://github.com/rustdesk/rustdesk/blob/master/src/lan.rs).
When enabled (the default), the service listens on UDP port 21119 and responds
to any `PeerDiscovery { cmd: "ping" }` protobuf message with a
`PeerDiscovery { cmd: "pong" }` response containing:

| Field      | Content                                                                   |
| ---------- | ------------------------------------------------------------------------- |
| `id`       | RustDesk device ID                                                        |
| `hostname` | Machine hostname                                                          |
| `username` | Currently active OS username (e.g. `CORP\alice` on domain-joined Windows) |
| `platform` | Operating system (`Windows`, `Linux`, `Mac OS`, `Android`)                |
| `mac`      | MAC address of the responding network interface                           |

No authentication, credentials, or prior knowledge of the target is required.
The only server-side control is the `enable-lan-discovery` boolean option,
which defaults to **enabled**.

## Requirements

- Nmap 7.00 or later (Lua 5.3 bitwise operators required)
- Root/Administrator privileges for UDP scanning (`-sU`)

No external Lua libraries are needed. The script contains its own minimal
proto3 encoder/decoder and RustDesk TCP framing implementation.

## Installation

Copy the script to Nmap's script directory, or reference it by path:

```bash
# By path (no installation needed)
sudo nmap -sU -p 21119 --script ./rustdesk-lan-discovery.nse <target>

# Or install system-wide
sudo cp rustdesk-lan-discovery.nse $(nmap --datadir)/scripts/
sudo nmap --script-updatedb
```

## Usage

### Scan a single host

```bash
sudo nmap -sU -p 21119 --script rustdesk-lan-discovery.nse <target>
```

### Scan a subnet

```bash
sudo nmap -sU -p 21119 --script rustdesk-lan-discovery.nse 192.168.1.0/24
```

### Force-probe all hosts regardless of UDP port state

By default the script only runs when nmap reports the port as `open` or
`open|filtered`. Use `rustdesk-lan-discovery.force=1` to probe every host in
the range, which is useful when all UDP ports appear filtered:

```bash
sudo nmap -sU -p 21119 --script rustdesk-lan-discovery.nse \
     --script-args rustdesk-lan-discovery.force=1 192.168.1.0/24
```

### Enable debug output

```bash
sudo nmap -sU -p 21119 --script rustdesk-lan-discovery.nse -d <target>
```

## Example Output

```
PORT      STATE SERVICE
21119/udp open  unknown
| rustdesk-lan-discovery:
|   RustDesk ID: 329796687
|   Hostname: matthews-macbook-pro.local
|   Username: mandreko
|   Platform: Mac OS
|_  MAC: aa:bb:cc:dd:ee:ff
```

## Script Arguments

| Argument                       | Default | Description                                |
| ------------------------------ | ------- | ------------------------------------------ |
| `rustdesk-lan-discovery.force` | off     | Probe every host regardless of port state  |
| `rustdesk-lan-discovery.tcp`   | off     | Enable the secondary TCP probe (see below) |

## Optional TCP Probe (`rustdesk-lan-discovery.tcp=1`)

> **Warning:** This probe causes RustDesk to display a visible
> incoming-connection notification on the target machine. It is disabled by
> default and should only be used with explicit authorisation.

When enabled, the script connects to TCP port 21118 (the RustDesk
direct-access port) and sends an unauthenticated `LoginRequest`. For hosts
configured **with no password**, the server returns a `LoginResponse`
containing `PeerInfo` with additional metadata:

| Field       | Content                                                 |
| ----------- | ------------------------------------------------------- |
| `Version`   | Exact RustDesk version string (e.g. `1.4.5`)            |
| `Installed` | `yes` / `no (portable)` — installed vs. portable binary |
| `Display`   | `Wayland` (Linux only, when applicable)                 |
| `Mode`      | `headless` (Linux only, when applicable)                |

For hosts **with a password set** (the common case), the server returns an
error response and only the UDP fields are shown. The scan does not crash or
stall.

```bash
sudo nmap -sU -p 21119 --script rustdesk-lan-discovery.nse \
     --script-args rustdesk-lan-discovery.tcp=1 <target>
```

Example output on a password-free host:

```
PORT      STATE SERVICE
21119/udp open  unknown
| rustdesk-lan-discovery:
|   RustDesk ID: 123456789
|   Hostname: dev-server
|   Username: ubuntu
|   Platform: Linux
|   MAC: aa:bb:cc:dd:ee:ff
|   Version: 1.4.5
|   Installed: yes
|_  Display: Wayland
```

## How It Works

### UDP probe (port 21119)

RustDesk's LAN discovery uses Protocol Buffers (proto3) over raw UDP. The
script hand-encodes the wire format with no external dependencies.

```
Client  ──UDP──►  RendezvousMessage {
                    peer_discovery (field 22): PeerDiscovery {
                      cmd (field 1): "ping"
                    }
                  }

Server  ◄──UDP──  RendezvousMessage {
                    peer_discovery (field 22): PeerDiscovery {
                      cmd      (field 1): "pong"
                      mac      (field 2): "aa:bb:cc:dd:ee:ff"
                      id       (field 3): "329796687"
                      username (field 4): "mandreko"
                      hostname (field 5): "matthews-macbook-pro.local"
                      platform (field 6): "Mac OS"
                    }
                  }
```

Proto definitions: `hbb_common/protos/rendezvous.proto`

### TCP probe (port 21118, opt-in)

RustDesk's direct-access port uses the same proto3 messages framed with a
custom variable-length header (`hbb_common/src/bytes_codec.rs`):

```
┌──────────────────────────────────────────────┐
│ Header (1–4 bytes, little-endian)            │
│   bits [1:0] → header size − 1              │
│               0 = 1 byte  (payload ≤ 63 B)  │
│               1 = 2 bytes (payload ≤ 16 KB) │
│               2 = 3 bytes (payload ≤ 4 MB)  │
│               3 = 4 bytes (payload ≤ 1 GB)  │
│   bits [N:2] → payload length               │
├──────────────────────────────────────────────┤
│ Payload — protobuf-encoded Message           │
└──────────────────────────────────────────────┘
```

The script sends a `Message { login_request: LoginRequest { ... } }` with no
password and parses the `Message { login_response: LoginResponse { peer_info:
PeerInfo { ... } } }` response.

Proto definitions: `hbb_common/protos/message.proto`

## Affected Code

| Finding             | CWE     | File                       | Description                                                                          |
| ------------------- | ------- | -------------------------- | ------------------------------------------------------------------------------------ |
| UDP enumeration     | CWE-306 | `src/lan.rs`               | `start_listening()` responds to unauthenticated pings with sensitive host metadata   |
| TCP info disclosure | CWE-200 | `src/server/connection.rs` | `on_login_msg()` returns `PeerInfo` including software version for no-password hosts |

## Mitigation

Users can disable LAN discovery in the RustDesk settings:

**Settings → Security → Uncheck "Enable LAN discovery"**

This sets the `enable-lan-discovery` option to `false`, causing the UDP
listener to silently drop all incoming discovery pings.

## Legal

This script is provided for authorised security testing, penetration testing
engagements, and bug bounty research only. Scanning networks or systems
without explicit permission is illegal in most jurisdictions. The author
assumes no liability for misuse.

## License

Same as Nmap — see https://nmap.org/book/man-legal.html

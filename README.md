# 万物互联 · dsh-wanwu-hulian

DSH 电脑端伴侣插件：「万物互联」把手机上的 DSH 内核与电脑上的 DSH Host 连成一条
**只属于这台机器和这台手机**的通道。

两种承载，共用同一套白名单与同一批 RPC/流语义：

| 承载 | 状态 | 说明 |
|---|---|---|
| **LAN 桥接**（TLS） | 稳定 | 独立 TLS 监听器 + 设备密钥配对 + 白名单 Remote 转发 + 会话导入导出；同 WiFi 下最省事，也最可控 |
| **P2P 数据面**（UDP） | **实验性** | 双方各自打洞直连，HKDF/HMAC 握手 + AES-256-GCM 逐帧加密；不依赖第三方中继，穿透成功后延迟更低 |

两者**不是**互斥关系：LAN 桥接不可用（手机不在同一网段）时才需要 P2P；P2P 失败时也绝不回退到任何中继。

License: Apache-2.0（见 `LICENSE`）。

## 为什么是两个监听器（LAN 桥接部分的设计理由）

Dedicated phone↔desktop channel for DSH. One isolated TLS listener on the desktop
app, separate from the GUI listener, carrying only the `/bridge/*` routes.

## Why a second listener

The GUI listener stays on loopback with its browser Cookie. Widening it would
expose the application's whole Remote surface — including `shell/run` — to the
LAN behind a single process token. The bridge instead binds its own concrete
interface, terminates its own TLS, and treats a paired device as a device, so
revocation is per device instead of all-or-nothing.

Cordis `webServer` isolation keeps them apart: bridge request and upgrade events
do not reach GUI listeners, and each instance owns its own `host`/`port`/`tls`.

## Routes

| Route | Purpose |
|---|---|
| `POST /bridge/pair` | Record a device's ed25519 public key (only inside a deliberate-open window) |
| `POST /bridge/auth` | Challenge (nonce), then signature, then a 15-minute ticket |
| `POST /bridge/rpc` | One whitelisted unary Remote call |
| `POST /bridge/import` | Import a phone session log as a native desktop session |
| `WS /bridge/mux` | Mounted stream carrier, frame-compatible with `/api/remote.mux` |

Wire details are in [`docs/LAN-BRIDGE-WIRE.md`](docs/LAN-BRIDGE-WIRE.md).

## Pairing is deliberate

Pairing is **shut by default**. An open `POST /bridge/pair` accepts any host on the
LAN that can mint an ed25519 key, and a paired device then reaches the default-allow
Remote surface below — so enrolment has to be something a human on this desktop
chooses, not something that happens because a port is reachable.

- `pairingEnabled: false` (the shipped value). Pairing answers `403 pairing-disabled`.
- `pairingEnabled: true` opens **one** window at start up for an attended first run,
  bounded by `pairingWindowMs` (default 5 minutes, a hard ceiling — a larger request
  is clamped, a negative one opens nothing).
- The running app can open a window on demand through the `lanBridgePairing` service
  (`openWindow({ durationMs })` / `closeWindow()` / `isOpen()`).

Inside a window, attempts are throttled per source address (5 failures, 10-minute
decay), and a `deviceId` that already exists is refused with `409 already-paired` —
pairing is insert-only, so a host cannot overwrite a paired device's public key, and
a revoked device cannot be resurrected by pairing again. Revocation is permanent.

### One-time six-digit code (code review 1.9.21 high #2, closed end to end)

Every open window mints **one** six-digit code (`createPairingCode`, 000000-999999,
leading zeros kept) and `POST /bridge/pair` must carry it as `code`:

| Property | Where | How |
|---|---|---|
| Shown on the desktop | `lanBridgePairing.currentCode()`; also logged as `code XXXXXX` when the window opens | `index.js` `announce()` |
| Expires with the window | `PairingGate.currentCode()` returns nothing once `isOpen()` is false | `pairing.js` |
| Single use | the first successful pairing calls `closeWindow()`, so a replayed code finds the window shut | `recordSuccess` |
| Guessing throttled | wrong/missing code answers `429 pairing-code-invalid` and charges the source address | `admit` |

The phone types the code in Settings → 桥接 → 配对 (cell `bridge-pair-code`), and the
kernel sends it as the `code` field of `bridge/pair`. `openWindow({ code })` still
accepts an explicit override for tests or an out-of-band token.

Residual limitation: the window itself is still opened by the desktop operator (config
`pairingEnabled` at boot, or the `lanBridgePairing` service), and whoever can read the
desktop log sees the code — the code proves possession of a desktop-shown secret, not
a per-device approval dialog.

## Policy

Default allow: session read/continue/fork, `fs/readFile`, `fs/listTree`,
workspace list/create, `settings/describe`, commands list/execute.

Refused regardless of `policy.json`: `shell/*`, `fs/writeFile`, `fs/delete`,
`plugin/*`, `settings/update`, `settings/replace`, `settings/mutate`,
`directoryPicker/*`. Those are remote execution or remote reconfiguration; a
broad `allow` entry cannot pull them in.

## Files under the DSH home

`<home>/lan-bridge/`: `peers.json` (pairings, revoked rows retained),
`policy.json` (optional allow/deny override).

## Session import (A: phone → desktop)

`src/convert/phone-to-v4.js` translates a phone `.jsonl` log into a v4 draft
(`{header, events}`). The desktop side then creates the session through
`ctx.sessionPersistence` and appends the events; this package never writes the
v4 container itself.

The measured differences it reconciles:

| Aspect | Phone | Desktop v4 |
|---|---|---|
| Container | plain `.jsonl` | `session.v4.jsonl.zstd`, multi-frame |
| Header | none | `{"type":"session","version":4,...}` |
| `user/message` data | `{message:{...}, source}` | `{content, source, role, id}` |
| `assistant/message` data | `{turn, step, message}` | adds `usage`, `stream` |
| config events | absent | `permission/preset`/`sandbox/mode`/`approval/policy` |
| turn numbering | restarts at 1 each turn | counts up across the session |

Turn structure is carried, not invented: the phone log already records
`turn/start`, `step/start`, `step/end`, and `turn/end`. Only `seq` is
renumbered and turn numbers are normalized.

`src/import-session.js` drives the desktop sequence: `create(header)` →
`handle.append(events)` → `handle.flush()` → `handle.close()`. The imported
session takes a fresh id, because `create` refuses an occupied one.

`POST /bridge/import` exposes that sequence: the device sends its raw `.jsonl`
text plus the target cwd, and receives the new session id. The device never needs
to know how the desktop stores sessions.

## Generating TLS material

```sh
node tools/make-cert.mjs .lan-bridge-tls 203.0.113.10
```

The phone pins this certificate at pairing. No public authority can issue for a
private LAN address.

## Verification

```sh
node tools/link-deps.mjs   # junction the desktop app's @deepseek-ai packages
node tools/run-tests.mjs
```

| Suite | Proves |
|---|---|
| `s0-isolation` | Two WebServer instances coexist; bridge routes are invisible to the GUI instance; disposal removes them |
| `s1-identity` | ed25519 pairing keys, nonce signatures, ticket freshness and binding |
| `s1-policy` | Default allow list, hard denial, `deny` precedence |
| `s1-state` | `peers.json` persistence, revocation retention, nonce single use |
| `s1-bridge-e2e` | Real TLS listener: pair → sign → ticket → forward → refuse → revoke |
| `s1-mux-e2e` | Real TLS listener: `wss` mux with a ticket → 3 items + end, `open-failed` for a refused endpoint, 401 handshake, cancel and disconnect both stop the upstream iterators |
| `s2-apply` | The plugin's own `apply` beside a live GUI listener: routes land on the isolated instance and the GUI port exposes none of them |
| `s2-host-simulation` | A real Cordis host with stubbed gateway/persistence: wrong code refused → code from the live window pairs → auth → rpc → mux → import |
| `s3-convert` | A real 12-event phone capture converts into a balanced v4 draft |
| `s3-import` | The import sequence — create → append → flush → close — against a contract-enforcing stub |

在本机离线环境（未安装宿主的 `@deepseek-ai/cordis` / `ws` 依赖）运行：旧 LAN 套件中可运行的 7 个通过，另外 5 个因缺少上述宿主依赖未能启动（与未改动的原始备份相同）；新增 P2P/方向/网关/宿主/脱敏 9 套件 48/48 通过。装好宿主依赖后按上面的 `link-deps` + `run-tests` 可跑完整 LAN 套件。

## Testing without a desktop restart

The desktop app loads this plugin only at boot, so `tools/stand-in-desktop.mjs`
boots the same plugin inside a real Cordis context over real TLS and prints the
device id and ticket the phone should be configured with. It is the desktop half
without the desktop: identical routes, identical policy, stub gateway and
persistence.

```sh
node tools/stand-in-desktop.mjs 18600 .standdesk-tls emulator-phone
```

Start it, push the printed `cert.pem` to the device as `/data/local/tmp/bridge-ca.pem`,
`adb reverse tcp:18600 tcp:18600`, then point the phone's 电脑连接 settings at
`127.0.0.1:18600`. Imported sessions log to stdout instead of being written to a
desktop store.

## Known limitations

- The phone kernel now has a WebSocket client (`dsh-core-cpp/include/dsh/net/ws_client.h`)
  that completes a mux handshake and exchanges frames. What is not yet wired is the
  long-lived stream pump on that client: no UI path opens a mux stream and forwards
  items into the conversation.
- The phone UI has no "move to desktop" entry yet; `POST /bridge/import` is reachable
  only from the kernel/probe side.
- Pairing is gated by a desktop-shown one-time six-digit code **and** a deliberate window; there is no per-device confirmation dialog. The operator still opens the window (`pairingEnabled` at boot or the `lanBridgePairing` service), and anyone reading the desktop log can read the code.
- No mDNS discovery: the device is configured with an explicit address.
- Reverse import (desktop → phone) is not implemented; a v4 log carries request
  bodies and replay state the phone kernel does not model, so a reverse converter
  would produce a transcript that looks complete but is not.
## P2P 数据面（实验性）

### 什么时候用
手机与电脑不在同一网段（手机走 4G/5G、电脑在家里/公司 NAT 后），LAN 桥接连不上时才用。
P2P 的目标是**直连**：没有第三方能读你的流量，也没有第三方替你转发**数据**。

### 分层（自下而上）
```
UDP socket + STUN(Binding/XOR-MAPPED-ADDRESS)      src/p2p/stun.js
rendezvous（信箱式注册/取对端候选，只走信令）      src/p2p/signaling.js
HS1: hello → auth{mac} → ready（双向认证）         src/p2p/handshake.js
AES-256-GCM 数据帧（12B nonce、AAD 含 seq、严格 seq）  src/p2p/crypto.js
可靠层（8B 头 + base64 分片/ACK/NACK/重传）        src/p2p/reliable.js
应用层（RPC {t:'req'|...} 与 mux {t:'mux'}）        src/p2p/transport.js
```

以上每一层的线上格式都与手机端 `dsh-flutter/lib/dsh/p2p/*` 逐字节一致（向量测试见 `tests/p2p-crypto.test.mjs`）。

### 安全边界（重要）
- PSK 只用于端到端握手与数据帧；**信令服务永远拿不到 PSK**；
- 握手成功**不等于**权限放宽：RPC 与 mux 仍逐条走 `decideEndpoint` 白名单，硬拒绝前缀与写权限照旧；
- 重放防护：严格 `seq > recv_seq`，连续 8 次回退直接断链；
- 不回退中继（没有 TURN）：打洞失败就是失败，明确报错。

### 默认关闭，按需开启
P2P 在**没有任何配置**时完全不启动（不建 UDP socket、不碰信令）。要开启需同时提供：

```json
{
  "p2pEnabled": true,
  "p2pBrokerUrl": "http://203.0.113.10:7443",
  "p2pStun": "203.0.113.10:3478",
  "p2pPeerId": "wanwu-pc",
  "p2pPhonePeerId": "android-phone",
  "p2pPsk": "<与手机端相同的 32 字节 PSK（hex）>",
  "p2pPeerPort": 3478
}
```

| 键 | 说明 |
|---|---|
| `p2pEnabled` | 必须是 `true` 才启动 |
| `p2pBrokerUrl` | 信令/rendezvous 地址 |
| `p2pStun` | `host:port`；缺省则不查 STUN |
| `p2pPeerId` / `p2pPhonePeerId` | 本端/对端 id |
| `p2pPsk` | 预共享密钥（与手机端同一份） |
| `p2pPeerPort` | 本端 UDP 端口（可与放行端口一致） |
| `p2pPhoneLanIp` | **仅测试**：手机候选只报回环地址时，补一个手机 LAN 地址让 PC 先发 knock；默认空 |
| `p2pWaitPeerTimeoutMs` / `p2pWaitPeerIntervalMs` | 等手机注册候选的总超时 / 轮询间隔（默认 600000 / 1000） |

### 已知限制
- 已用真实手机端 + 隔离的真实 DSH 0.3.0-rc.4 及 0.4.0-alpha.1 host 验证 P2P 握手、`session/list`、`session/create`、`session/prompt` 并收到模型回复；验证用了 adb reverse、测试项 `p2pPhoneLanIp` 和本地模型，未验证公网信令/STUN/TURN；
- DSH 0.4 残留端点差异：手机仍订阅 `$events` 与 `sessionAutoResume/watch`（mux 报 no active Remote method exports）；`goals/get` 期望 `agentId`、`commands/list` 需要 `agentId`，手机调用形状尚未对齐。`skills/list`、`schedule/catalog` 已因只读白名单放行而 OK；
- 打洞对**双方都对称 NAT** 的情况无解（不做中继）；
- 生产信令服务需要另外部署；`tools/stand-in-p2p-desktop.mjs` 含本地开发用 broker。

## 测试
```bash
# P2P + 脱敏（本仓库离线可跑，Node 24+）：
node --test tests/p2p-crypto.test.mjs      # 向量/握手
node --test tests/p2p-reliable.test.mjs    # 分片/丢包重传/去重
node --test tests/p2p-transport.test.mjs   # RPC/mux/白名单
node --test tests/p2p-session.test.mjs     # PSK/knock/来源校正
node --test tests/p2p-startup.test.mjs     # 晚启动轮询/取消
node --test tests/p2p-direction.test.mjs   # PC↔phone 方向口径
node --test tests/wanwu-gateway-peer.test.mjs # gateway PeerScope
node --test tests/wanwu-host-smoke.test.mjs   # 真 host 的 policy/状态 smoke
node --test tests/no-secrets.test.mjs      # 脱敏自查（防回归）
```

## P2P 数据面的方向口径（与手机端必须一致）

手机端 `dsh-flutter/lib/dsh/p2p/handshake.dart:216-217` 按**角色**决定方向：

```dart
Uint8List get sendKey => role == 'phone' ? keys!.kPhone2Pc : keys!.kPc2Phone;
Uint8List get recvKey => role == 'phone' ? keys!.kPc2Phone : keys!.kPhone2Pc;
String get sendDir => role == 'phone' ? 'p2c' : 'c2p';
String get recvDir => role == 'phone' ? 'c2p' : 'p2c';
```

即：**手机发 `p2c`（kPhone2Pc）/ 收 `c2p`（kPc2Phone）**，所以**电脑端必须发 `c2p`、收 `p2c`**。

`src/p2p/session.js` 早先把 PC 侧写成「发 `p2c`、收 `c2p`」——两端同名字符串指向相反方向，
真机跨端每一帧都 `AUTH_TAG`（联调实测）。现在已改为 PC 发 `c2p`、收 `p2c`；
回归测试见 `tests/p2p-direction.test.mjs`（含一条「写反必须失败」的自检，防止测试空转）。

联调工具：`tools/stand-in-p2p-desktop.mjs`（本地 broker + P2pSession + 最小 gateway）
与 `tools/p2p-rpc-client.mjs`（以手机 role 对拍 RPC）；联调用的本地日志与截图不随公开仓库发布。

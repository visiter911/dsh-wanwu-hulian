# LAN Bridge 线上协议（S0 契约）

两端实现必须严格按此契约，不得各自发挥。所有字段名大小写敏感。

## 传输

- 监听：`TLS`（https / wss），证书与私钥由电脑侧生成（SCRY 自签，手机首次信任）
- 端口：独立于 GUI 的 53837，默认 `53900`
- 绑地址：**必须**是具体局域网 IP 字面量（如 `203.0.113.10`），禁止通配
- 与 GUI 完全分离：桥接只注册下面四条路由，**不挂** GUI 的 60 个端点

## 路由

### 1. `POST /bridge/pair`

请求：
```json
{"deviceId":"phone-<uuid>","pubKey":"<base64 raw ed25519 公钥 32B>","name":"<显示名>"}
```

响应 200：
```json
{"ok":true,"peerId":"<同上 deviceId>","pairedAt":<ms>}
```

失败：`{"ok":false,"error":"pairing-disabled"}` / `"invalid-pubkey"`。

电脑侧落地：`<DSH home>/lan-bridge/peers.json`：
```json
{"peers":[{"deviceId":"...","pubKey":"...","name":"...","pairedAt":123,"revoked":false}]}
```

### 2. `POST /bridge/auth`

两步质询-应答。

**第 1 步**（取 nonce）：
```json
{"deviceId":"phone-x"}
```
→ `{"ok":true,"nonce":"<base64 32B>","expiresAt":<ms>}`

**第 2 步**（交签名）：
```json
{"deviceId":"phone-x","nonce":"<原样回传>","signature":"<base64 ed25519(priv, nonce)>"}
```
→ `{"ok":true,"ticket":"<不透明串>","expiresAt":<ms>,"scopes":["session/*","fs/readFile",...]}`

失败：`{"ok":false,"error":"unknown-device"|"revoked"|"bad-signature"|"nonce-expired"}`。

nonce 一次性：验签后立刻作废；有效期 60s。ticket 有效期 15min，不做刷新（到期重新 auth）。

### 3. `POST /bridge/rpc`（一元 RPC）

请求头必须带 `x-bridge-ticket: <ticket>`。

请求体：
```json
{"rpcId":"<任意>","endpoint":"session/list","args":{...}}
```

响应 200（成功）：
```json
{"ok":true,"value":{...},"rpcId":"<原样>"}
```
（`value` 就是该 endpoint 在电脑侧原生 RPC 的 `result.value`，透明透传）

响应 200（业务失败）：
```json
{"ok":false,"rpcId":"...","error":{"code":"...","message":"..."}}
```

响应 403（endpoint 不在白名单或 ticket 无效）：
```json
{"ok":false,"error":{"code":"forbidden","message":"endpoint not allowed: <名称>"}}
```

### 4. `WS /bridge/mux`（流）

Upgrade 请求头必须带 `x-bridge-ticket: <ticket>`。

**帧格式与电脑侧 `/api/remote.mux` 完全一致**，逐字复用：

上行（手机→电脑）：
```json
{"type":"open","streamId":"s1","endpoint":"session/messages","payload":{"args":{"request":{...}}}}
{"type":"cancel","streamId":"s1"}
{"type":"end","streamId":"s1"}
```

下行（电脑→手机）：
```json
{"type":"item","streamId":"s1","value":{...}}
{"type":"end","streamId":"s1","reason":"completed"}      // 或 "error"
{"type":"open-failed","streamId":"s1","error":{...}}
```

`item` 的 `value` 就是电脑侧流产生的原始 item，**不改写、不包装**。

## 命名空间白名单（默认）

允许：
```
session/list  session/messages  session/prompt  session/cancel
session/fork  session/create    session/rename  session/archive  session/unarchive
session/modelCatalog  session/selectModel  session/setReasoning
fs/readFile   fs/listTree       workspace/list  workspace/create
settings/describe  commands/list  commands/execute
```

禁止（无论谁要求，默认一律拒绝）：`shell/*`、`fs/writeFile`、`fs/delete`、`plugin/*`、
`settings/update`、`settings/replace`、`settings/mutate`、`directoryPicker/*`。

白名单可在 `<DSH home>/lan-bridge/policy.json` 逐条开启（默认全关）：
```json
{"allow":["session/*","..."],"deny":["shell/*"]}
```
`deny` 优先级高于 `allow`。

## 错误码

| code | 含义 |
|---|---|
| `unauthenticated` | 无 ticket 或 ticket 无效/过期 |
| `forbidden` | endpoint 不在白名单 |
| `bad-request` | 请求体不合法 |
| `upstream-error` | 电脑侧原生 RPC 返回失败 |
| `bridge-down` | 桥接未启动 |

## 与 GUI 的关系（不可逾越）

- GUI 监听器继续只绑 `127.0.0.1` + 浏览器 cookie
- 桥接监听器不注册 GUI 的任何路由，也不复用 `dsh-auth-*` cookie
- 桥接实例用 `ctx.isolate('webServer')` 独立挂载，事件不跨隔离
- 桥接的请求事件**不得**广播给 GUI 的页面

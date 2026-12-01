# RDLink 控制台 API 契约（v1）

供鸿蒙端（ArkTS）与 Windows 端实现留痕上报时对接。
**字段口径以本文件与 PRD §6.2 为准，两端不得各自命名**（PRD R-14 防漂移）。

- 基地址：`http://<console-host>:21114`
- 内容类型：`application/json; charset=utf-8`
- 认证：`Authorization: Bearer <token>`（除 `/healthz`、`/api/v1/version`、`/api/v1/auth/login`、`/api/v1/auth/register` 外均需）
- 协议版本：`1`（由 `GET /api/v1/version` 返回）

> ⚠️ 请求体使用 `DisallowUnknownFields` 解析：**字段名拼错或多余字段会导致 400**。
> 这是刻意设计 —— 静默丢弃字段会造成留痕缺列，比报错更难发现。

---

## 1. 健康检查与版本

### `GET /healthz`
无需认证。

```json
{ "status": "ok", "time_ms": 1758300000000 }
```

### `GET /api/v1/version`
无需认证。客户端应在配置控制台地址后先调此接口做兼容性自检。

```json
{ "name": "rdlink-console", "version": "0.1.0", "protocol": "1" }
```

---

## 2. 认证

### `POST /api/v1/auth/login`

请求：

```json
{
  "username": "alice",
  "password": "<口令>",
  "totp_code": "123456（仅当账号已开启双重验证时必填）",
  "device_id": "设备唯一标识（建议 app.uuid）",
  "my_id": "本机 RustDesk ID"
}
```

`device_id` 与 `my_id` 也可通过请求头携带：`X-RDLink-Device-Id` / `X-RDLink-My-Id`；
请求体中的值优先。**建议至少提供一种**，否则登录留痕缺少设备标识（FR-11-6）。

响应 `200`：

```json
{
  "token": "<访问令牌>",
  "expires_at": 1758343200000,
  "token_type": "Bearer",
  "account": { "id": 1, "username": "alice", "display_name": "Alice", "role": "admin" }
}
```

失败 `401`：口令错误、账号不存在、账号锁定（**不区分三者**，避免账号枚举）；
`error=2fa_required` —— 账号已开启双重验证但未带 `totp_code`（口令本身已通过，补码重试即可）；
`error=2fa_invalid_code` —— 验证码不正确或已过期（计入失败次数，防 6 位码暴力枚举）。
失败 `403`：账号已停用。

> 无论成功或失败，服务端都会写入一条登录留痕（FR-11-6）；
> 用户不存在时也会执行一次等价耗时的口令校验，以消除时序差异。
> 开启双重验证后成功登录的留痕 `method=password+totp`。

### `POST /api/v1/auth/register`
**免认证**。自助注册，**仅当服务端开启 `RDLINK_CONSOLE_ALLOW_SELF_REGISTER=true` 时可用**
（默认关闭；关闭时任何请求都返回 `403 error=self_register_disabled`）。

请求：

```json
{
  "username": "carol",
  "display_name": "Carol（可选）",
  "password": "<至少 12 个字符，最多 72 字符>",
  "device_id": "设备唯一标识（建议 app.uuid）",
  "my_id": "本机 RustDesk ID"
}
```

字段约束：`username` 3~128 个字符，仅允许字母、数字与 `_ . @ -`；
`display_name` ≤ 64 个字符。响应与 `/auth/login` **完全同构**（注册成功即登录，
直接返回令牌与账号信息），客户端无需二次请求。

响应 `201`：同登录响应；注册同时写入一条成功的登录留痕（`action=login`）
与服务端审计事件（`account_register`）。

失败 `400 error=invalid_input`：字段非法（用户名格式、口令强度等，文案可直接展示）；
失败 `403 error=self_register_disabled`：服务端未开放自助注册；
失败 `400`：用户名已被占用（提示"用户名已被占用，请换一个用户名"）。

> 注册账号的角色**恒为 user**；管理员账号只能由管理员通过 `POST /api/v1/accounts` 创建。

### 双重验证（FR-11-2FA，TOTP RFC 6238：SHA1 / 30 秒 / 6 位 / ±1 窗口）

三步绑定流程，全部需认证：

1. `POST /api/v1/accounts/2fa/setup` —— 生成新密钥（落库但**未启用**），响应**仅此一次**：

   ```json
   { "secret": "GEZD...（Base32 无填充）", "otpauth_uri": "otpauth://totp/RDLink%20Console:alice?secret=...&issuer=RDLink+Console&algorithm=SHA1&digits=6&period=30" }
   ```

   用户在验证器 App（Google Authenticator 等）中手动录入 `secret` 或导入 URI。
   重复调用会覆盖未启用的旧密钥；已开启状态下返回 400。

2. `POST /api/v1/accounts/2fa/enable`，请求 `{ "code": "123456" }` ——
   用验证器当前验证码确认绑定，通过后正式启用。响应 `{ "status": "ok", "message": ... }`。

3. `POST /api/v1/accounts/2fa/disable`，请求 `{ "password": "<口令>" }` ——
   关闭需口令确认本人（防止令牌被劫持后关闭 2FA）；密钥一并清空，下次开启走全新密钥。

`GET /api/v1/me` 的响应含 `"totp_enabled": true|false` 供客户端展示状态。

### `POST /api/v1/auth/logout`
需认证。吊销当前令牌（FR-11-10），响应 `204`，无响应体。

### `GET /api/v1/me`
需认证。

```json
{ "id": 1, "username": "alice", "display_name": "Alice", "role": "admin", "totp_enabled": false }
```

### `POST /api/v1/accounts/password`
需认证。修改自身口令；成功后**该账号所有既有令牌立即失效**，客户端需重新登录。

```json
{ "old_password": "...", "new_password": "（至少 12 个字符）" }
```

### `POST /api/v1/accounts`
需认证 + 管理员。

```json
{ "username": "bob", "display_name": "Bob", "password": "（至少 12 个字符）", "role": "user" }
```

响应 `201`，只回显非敏感字段（**永不回传口令或哈希**）。

---

## 3. 留痕上报（FR-11-7 核心）

### `POST /api/v1/audit/sessions`
需认证。**幂等**，同一端点同时服务实时上报（1 条）与离线补传（N 条）。

请求：

```json
{
  "items": [
    {
      "session_id": "会话唯一键，两端一致",
      "direction": 0,
      "account_id": 1,
      "controller_id": "1262893008",
      "controller_platform": "android",
      "controlled_id": "306503597",
      "controlled_platform": "windows",
      "controlled_hostname": "DESKTOP-XXX",
      "link_type": 1,
      "started_at": 1758300000000,
      "ended_at": 1758300060000,
      "duration_ms": 60000,
      "result": 0,
      "fail_reason": "",
      "local_ip": "112.17.241.177",
      "remote_ip": "39.170.25.165",
      "device_id": "上报方设备标识"
    }
  ]
}
```

字段说明：

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `session_id` | string | ✅ | 会话唯一键，仅允许字母/数字/`-`/`_`/`.`，≤64 字符 |
| `direction` | int | ✅ | `0` 出站（本机为控制端）/ `1` 入站（本机为被控端） |
| `account_id` | int | — | 未登录时省略 |
| `controller_id` | string | ✅ | 控制端设备 ID |
| `controlled_id` | string | ✅ | 被控端设备 ID |
| `link_type` | int | ✅ | `0` 未知 / `1` 直连 / `2` 中继 |
| `started_at` | int64 | ✅ | 毫秒时间戳 |
| `ended_at` | int64 | — | 毫秒；提供时必须 ≥ `started_at` |
| `duration_ms` | int64 | — | 非负 |
| `result` | int | ✅ | `0` 成功 / `1` 失败 / `2` 中断 |
| `local_ip` / `remote_ip` | string | — | 明文或已打码都可；**服务端会兜底打码** |
| `device_id` | string | — | 缺省时取请求头 `X-RDLink-Device-Id` |

响应 `200`：

```json
{
  "results": [
    { "index": 0, "session_id": "sess-1", "direction": 0, "status": "created" },
    { "index": 1, "session_id": "sess-2", "direction": 0, "status": "updated" },
    { "index": 2, "session_id": "", "status": "rejected", "error": "..." }
  ],
  "summary": { "created": 1, "updated": 1, "rejected": 1 }
}
```

**客户端出队规则（务必按此实现，否则会丢数据或无限重试）**：

| 情形 | 客户端动作 |
|---|---|
| HTTP 200 且该条 `status` ∈ {`created`,`updated`} | ✅ 服务端已接收，**移出本地队列** |
| HTTP 200 但该条 `status` = `rejected` | ⚠️ 该条数据本身有问题，标记为"需人工处理"，**不要无限重试** |
| HTTP 400/413/5xx | ⏳ 整体未接受，**保留队列**，下次启动或下次会话结束时重试 |

幂等语义：键为 `(session_id, direction)`。同键重复上报视为**补传/修正**，
只更新本次提供的字段：

- `ended_at` / `duration_ms`：仅在本次提供时覆盖（不会把已有值抹掉）；
- 其它字段：空串**不会**覆盖旧值，非空值以本次为准。

因此推荐的上报节奏是：**会话开始先报一次（先写后连），会话结束再报一次补全结果**。

批量限制：单次最多 **500** 条；请求体上限 **2 MiB**。

### `POST /api/v1/audit/logins`
需认证。同样幂等，用于上报客户端侧登录相关事件
（服务端自身的登录/失败/登出已在认证流程中自动留痕）。

请求：

```json
{
  "items": [
    {
      "ts": 1758300000000,
      "account_id": 1,
      "account_name": "alice@example.com",
      "action": "logout",
      "method": "password",
      "result": 0,
      "fail_reason": "",
      "api_server": "console.example.com",
      "device_id": "dev-1",
      "my_id": "1262893008"
    }
  ]
}
```

| 字段 | 说明 |
|---|---|
| `action` | `login` / `logout` / `login_fail` / `token_refresh` |
| `result` | `0` 成功 / `1` 失败 |
| `idem_key` | 可选。省略时服务端按 `device_id｜my_id｜action｜ts` 兜底生成，保证补传幂等 |

`account_name` 与留痕中的 IP 由服务端统一打码（`a***@example.com`、`112.17.*.*`），
客户端传明文即可。**来源 IP 以服务端观测为准，不采信客户端上报**。

---

## 4. 检索与导出（FR-11-9）

需认证（`/api/v1/audit-events` 另需管理员）。

### `GET /api/v1/sessions`

查询参数：

| 参数 | 说明 |
|---|---|
| `account_id` | 账号 ID |
| `controller_id` / `controlled_id` | 按两端设备 ID 过滤 |
| `session_id` | 精确匹配某次会话（可查到双端两条） |
| `direction` | `0` / `1` |
| `result` | `0` / `1` / `2` |
| `link_type` | `0` / `1` / `2` |
| `from_ms` / `to_ms` | 按 `started_at` 的时间范围（毫秒时间戳） |
| `limit` / `offset` | 分页，`limit` 上限 1000，默认 100 |

响应：

```json
{
  "total": 1,
  "limit": 100,
  "offset": 0,
  "items": [
    {
      "session_id": "sess-1",
      "direction": 0,
      "account_id": 1,
      "controller_id": "1262893008",
      "controller_platform": "android",
      "controlled_id": "306503597",
      "controlled_platform": "windows",
      "controlled_hostname": "DESKTOP-XXX",
      "link_type": 1,
      "started_at": 1758300000000,
      "ended_at": 1758300060000,
      "duration_ms": 60000,
      "result": 0,
      "fail_reason": "",
      "local_ip_masked": "112.17.*.*",
      "remote_ip_masked": "39.170.*.*",
      "reporter_device_id": "dev-1",
      "received_at": 1758300060123,
      "updated_at": 1758300060123
    }
  ]
}
```

`direction` / `link_type` / `result` 在 JSON 中为**数字**（与上报口径一致）；
导出文件里会同时给出数字与可读文本。

### `GET /api/v1/sessions/stats`
同查询参数（忽略分页）。

```json
{
  "total": 12, "success": 10, "failure": 1, "interrupted": 1,
  "direct": 8, "relay": 4, "total_duration_ms": 720000, "avg_duration_ms": 60000
}
```

### `GET /api/v1/sessions/export?format=csv|json`
同查询参数。返回文件流，响应头含：

- `Content-Disposition: attachment; filename="rdlink-sessions-<时间戳>.csv"`
- `X-Row-Count: <行数>`

单次导出上限 50000 行。CSV 带 UTF-8 BOM（Excel 友好），并对
`=`/`+`/`-`/`@` 开头的字段加单引号前缀，防公式注入。

### `GET /api/v1/logins` / `GET /api/v1/logins/export`
登录留痕的检索与导出，参数与上面对应：

| 参数 | 说明 |
|---|---|
| `account_id` | 账号 ID |
| `device_id` | 设备标识 |
| `action` | `login` / `logout` / `login_fail` / `token_refresh` |
| `result` | `0` / `1` |
| `from_ms` / `to_ms` | 按 `ts` 的时间范围 |

### `GET /api/v1/devices?limit=&offset=`
设备画像列表（由上报累积，不含任何凭据）。

### `GET /api/v1/audit-events?limit=&offset=`（管理员）
服务端自身审计事件（账号创建、引导、口令修改等）。

---

## 5. 错误响应

```json
{ "error": "invalid_credentials", "message": "用户名或口令不正确" }
```

| HTTP | `error` | 触发条件 |
|---|---|---|
| 400 | `invalid_body` | 请求体非合法 JSON / 含未知字段 / 尾随内容 |
| 400 | `invalid_query` | 查询参数非法（枚举越界、非整数等） |
| 400 | `invalid_input` | 业务输入校验失败（如口令过短） |
| 400 | `empty_batch` | `items` 为空 |
| 401 | `missing_token` | 未携带 `Authorization` |
| 401 | `invalid_credentials` | 登录凭据错误或账号锁定 |
| 401 | `invalid_token` | 令牌无效 / 过期 / 已吊销 |
| 403 | `account_disabled` | 账号已停用 |
| 403 | `forbidden` | 需要管理员权限 |
| 404 | `not_found` | 资源不存在 |
| 409 | `conflict` | 资源已存在（如用户名重复） |
| 413 | `batch_too_large` | 单次上报超过 500 条 |
| 500 | `internal_error` | 服务内部错误（细节只进服务端日志） |

响应头 `X-Request-Id` 可与服务端日志关联排障。

---

## 6. 客户端实现要点（鸿蒙端 / Windows 端）

1. **先写后连**：会话开始即写入本地 `session_record`，再发起连接；连接被中断也留有记录（FR-11-1）。
2. **上报与展示分离**：`session_record` 面向用户（可删）；`audit_log` / `login_record` 不提供单条删除，仅按保留期清理（FR-11-3）。
3. **离线队列**：上报失败写入本地 `audit_outbox`，幂等键 = `session_id`（登录事件用 `kind｜account｜ts`）；下次启动或下次会话结束时批量补传（≤500 条/次）。
4. **降级不影响核心功能**：未配置控制台地址或未登录时，仅做本地留痕，**不得阻断连接流程**（FR-11-5）。
5. **令牌处理**：令牌仅存内存或密文落盘，**禁止写入日志、导出文件与上报负载**（FR-11-10）；登出后立即清除本地令牌。
6. **被控端留痕**（FR-11-8）：Windows 端上报 `direction=1` 的记录，与鸿蒙端的 `direction=0` 共享同一 `session_id`，便于两端对齐。

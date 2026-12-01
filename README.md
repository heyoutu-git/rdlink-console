# RDLink Console

RDLink 自托管控制台 —— 账号登录与**双端连接留痕**的集中存储与检索服务。

它**旁挂**在 `hbbs` / `hbbr` 之侧，不参与 RustDesk 协议链路、不改造服务端本体，
只解决一个具体问题：**回答"谁在什么时候连了哪台机器"**。

> 对应 RDLink 鸿蒙版 PRD 的 **FR-11**（账号与连接留痕）服务端落地，
> 即 §6.6「旁挂的自托管控制台」。字段口径严格对齐 PRD §6.2（唯一真源）。

---

## 为什么不用现成的 `rustdesk-api`

`lejianwen/rustdesk-api` 提供的是**它自己的**登录日志与链接日志表，
不认识 PRD 定的字段口径 —— 没有 `session_id` 幂等键、没有 `direction` 双端视角、
没有 `controller_id` / `controlled_id` 分离、没有 `link_type`。
FR-11-7 的幂等补传端点与 FR-11-9 的集中视图它都给不了。

因此这里只做"留痕 + 账号"这一小块，边界清晰：

| 做 | 不做 |
|---|---|
| 账号登录 / 自助注册（可开关）/ 令牌 / 登录留痕 | ❌ 替换或改造 `hbbs` / `hbbr`（PRD C-04） |
| 会话留痕的幂等接收与双端对齐 | ❌ "强制登录后才能发起连接"（PRD C-05，需 hbbs fork） |
| 按账号 / 设备 / 时间段的检索与导出 | ❌ 地址簿、文件传输、Web 终端等 rustdesk-api 的其它能力 |
| 脱敏、保留期、审计门禁 | ❌ 接入官方云服务（PRD C-03） |

---

## 快速开始

### 环境要求

- Go **1.24+**（本项目在 **1.27.1** 上开发验证）
- 无 CGO 依赖：SQLite 使用纯 Go 实现（`modernc.org/sqlite`），Windows 上无需安装 gcc

### 构建与运行

```bash
# 1) 拉依赖
go mod download

# 2) 构建（版本号注入）
go build -ldflags "-X main.version=0.1.0" -o bin/rdlink-console ./cmd/rdlink-console

# 3) 配置（复制模板后填写）
cp deploy/env.example .env
#   ⚠️ 至少要设置 RDLINK_CONSOLE_JWT_SECRET 与初始管理员账号

# 4) 仅校验配置（不启服务，适合部署前自查）
./bin/rdlink-console -check-config

# 5) 启动
set -a && . ./.env && set +a
./bin/rdlink-console
```

Windows 上可用 `scripts\build.bat`（自动注入版本、设置隔离的构建缓存）。

### 生成 JWT 密钥

```bash
openssl rand -base64 48
```

> 该值泄露等于任何人都能伪造管理员令牌；请按密钥标准管理，不要入库、不要进截图。

### 首次启动

若配置了 `RDLINK_CONSOLE_BOOTSTRAP_ADMIN_USER`：

- 同时给了 `_PASSWORD` → 用它创建管理员；
- 未给 `_PASSWORD` → 随机生成 32 位口令并**仅打印一次**到控制台。

**首次登录后请立即修改口令**（`POST /api/v1/accounts/password`），
改密会使该账号所有既有令牌立即失效。

---

## 架构

```
cmd/rdlink-console/     进程入口：配置 → 装配 → HTTP 服务 → 优雅关闭 → 后台清理
internal/
  config/               环境变量加载与校验（fail-fast，无密钥类默认值）
  logging/              slog 构造 + 脱敏工具
  model/                领域模型与上报 DTO（字段口径对齐 PRD §6.2）
  store/                SQL 与迁移（唯一持有 *sql.DB 的层）
    migrations/         版本化迁移（embed 内置，启动自动应用）
  auth/                 口令哈希与令牌签发/校验（纯函数，不依赖存储）
  service/              业务层：接口 + 未导出实现 + New 装配入口
  httpapi/              HTTP 层：路由、中间件、处理器、来源 IP 解析
scripts/                smoke.sh（端到端冒烟）、build.bat（Windows 构建）
deploy/                 env.example、NSSM 服务安装脚本
docs/API.md             上报与检索接口契约（供鸿蒙端 / Windows 端对接）
```

### 分层约定（对应 PRD §5.3「服务层接口化」的意图，按 Go 惯例落地）

| PRD 概念 | 本项目落地 |
|---|---|
| `IXxxService` 接口 | `service` 包导出的 `AccountService` / `AuditService` / `QueryService` |
| `XxxServiceImpl` | 同包内**未导出**的 `accountService` / `auditService` / `queryService` |
| `ServiceLocator` | `service.New(Deps)` —— 唯一装配入口 |

实现类型不导出，外部只能通过接口使用，因此既拿到"面向接口编程"的收益
（可替换、可 mock、可测），又避免了为每个实现单独建包建目录的样板开销。

---

## 数据与安全设计

### 表结构

| 表 | 用途 | 主键 / 幂等键 | 保留期 |
|---|---|---|---|
| `session_record` | 会话留痕（双端同构） | `(session_id, direction)` | 365 天 / 20 万行 |
| `login_record` | 登录留痕 | `idem_key`（唯一） | 365 天 / 5 万行 |
| `audit_event` | 服务端审计事件 | 自增 ID | 180 天 / 5000 行 |
| `device` | 设备画像（由上报累积） | `device_id` | 跟随上报 |
| `account` | 账号 | `username`（唯一） | 长期 |
| `token_denylist` | 令牌吊销标记（只存 jti） | `jti` | 过期即清 |
| `login_attempt` | 登录失败计数 | `username` | 30 天未活动即清 |

**为什么 `session_record` 的主键是 `(session_id, direction)`**：同一次会话会由控制端
（`direction=0`）与被控端（`direction=1`）各上报一条，二者共享 `session_id`。
若只用 `session_id` 做主键，两端记录会互相覆盖，FR-11-8 的"两端对齐"就失效了。

### 安全要点

| 项 | 做法 |
|---|---|
| 口令 | bcrypt 哈希（默认 cost 12），**永不落明文、永不入日志** |
| 账号枚举 | 账号不存在时执行等价耗时的口令校验，并统一返回"用户名或口令不正确" |
| 暴力破解 | 连续失败 N 次临时锁定（默认 5 次 / 15 分钟） |
| 令牌 | HS256 且**签发与校验两侧都显式锁定算法**（`WithValidMethods`），杜绝 `alg=none` 与算法混淆；时间校验使用与签发一致的时间源 |
| 登出 / 改密 | 登出按 `jti` 立即吊销；改密触发账号级全量吊销，旧令牌立刻失效 |
| 来源 IP | 仅当直连对端落在**受信代理网段**内才采信转发头，并**从右往左**取第一个非受信地址（右侧更难伪造）；未配置受信网段时一律用 TCP 对端地址 |
| 脱敏 | IP 默认打码（`112.17.*.*`）且服务端**兜底**打码；账号名打码（`a***@x.com`）；CSV 防公式注入；导出不含任何凭据 |
| 日志 | 只记方法/路径/状态/耗时/来源 IP/请求 ID；**不记请求体、不记 `Authorization`、不记查询串原文** |
| 错误回显 | 5xx 只回 `internal_error`，细节仅进服务端日志 |

### 已知边界

- **上报端点需要令牌**：被控端（Windows）上报 `direction=1` 的记录时同样需要账号令牌。
  如果希望"被控端无需账号即可上报"，需要引入设备级凭据（未实现，属后续扩展）。
- **不提供"强制登录才能连接"**：那需要把 `hbbs` 换成社区 fork（PRD C-05 / R-11）。
- **单机 SQLite**：适合自托管小规模场景。若需横向扩展，存储层已隔离在 `internal/store`，
  换 MySQL 只需替换 DSN 与迁移方言。

---

## 部署

### Windows（NSSM 服务，与现有 hbbs/hbbr 同款形态）

```powershell
# 以管理员身份运行
cd deploy
.\install-service.ps1 -BinPath "C:\rdlink-console\rdlink-console.exe" `
                      -DataDir "C:\rdlink-console\data" `
                      -JwtSecret "<你的密钥>" `
                      -AdminUser "admin" -AdminPassword "<初始口令>"
```

脚本会创建名为 `RDLinkConsole` 的自动启动服务并写入环境变量。
**建议只监听 `127.0.0.1:21114`，由反向代理暴露 HTTPS**：

```nginx
location / {
    proxy_pass http://127.0.0.1:21114;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Real-IP $remote_addr;
}
```

同时必须把代理网段写入 `RDLINK_CONSOLE_TRUSTED_PROXY_CIDRS`（如 `127.0.0.1/32`），
否则记录的来源 IP 全是 `127.0.0.1`。**绝不要填 `0.0.0.0/0`** —— 那等于允许伪造来源 IP，
与 PRD R-12 描述的 `GIN_TRUST_PROXY` 默认信任所有代理是同一类问题。

### 反向代理清单

- [ ] 只监听回环地址，公网仅经反代 + HTTPS
- [ ] `RDLINK_CONSOLE_TRUSTED_PROXY_CIDRS` 填代理网段（**不是** `0.0.0.0/0`）
- [ ] `RDLINK_CONSOLE_ALLOW_SELF_REGISTER=false`（账号由管理员创建）
- [ ] `RDLINK_CONSOLE_JWT_SECRET` 足够随机（≥32 字节）且已备份到密钥管理系统
- [ ] 首次登录后立即修改初始管理员口令
- [ ] 数据目录权限收紧（仅服务账号可读写）

---

## 测试

```bash
# 单元测试（15 个用例：幂等、双端对齐、部分失败、脱敏、CSV 注入、锁定、吊销、清理）
go test -count=1 ./...

# 静态检查
go vet ./...
gofmt -l .

# 端到端冒烟（编译 → 起服务 → 登录 → 上报 → 幂等复报 → 检索 → 导出 → 登出）
bash scripts/smoke.sh
```

冒烟当前覆盖 **22 条断言**，含"重复上报不新增记录""响应中无明文公网 IP"
"登出后令牌立即失效"等关键行为。

> `go test -race` 需要 CGO 与 gcc，在未安装 MinGW 的 Windows 上会跳过；
> 本项目并发面较小（HTTP handler + 一个后台清理 goroutine），
> 已通过 `context` 取消保证无 goroutine 泄漏。

---

## 与 PRD 的对应关系

| PRD 条目 | 本项目实现 |
|---|---|
| FR-11-5 账号登录（可选开关） | `POST /api/v1/auth/login`；客户端未配置时降级为纯本地留痕（客户端职责） |
| 自助注册（PRD §6.6 APP_REGISTER） | `POST /api/v1/auth/register`，受 `RDLINK_CONSOLE_ALLOW_SELF_REGISTER` 门控（默认关闭）；注册即登录，角色恒为 user |
| FR-11-6 登录留痕 | 认证流程内自动写入；失败与锁定同样留痕；另有 `POST /api/v1/audit/logins` 补充客户端侧事件 |
| FR-11-7 幂等上报 + 离线补传 | `POST /api/v1/audit/sessions`，幂等键 `(session_id, direction)`，逐条状态回报 |
| FR-11-8 被控端留痕 | `direction=1` 记录，与鸿蒙端共享 `session_id`（**Windows 端上报逻辑属外部依赖，需单独排期**） |
| FR-11-9 服务端集中视图 | `GET /api/v1/sessions`、`/stats`、`/logins`、`/devices` |
| FR-11-4 导出与脱敏 | `GET .../export?format=csv\|json`，BOM + 公式注入防护 + 无凭据字段 |
| FR-11-10 令牌生命周期 | 最短有效期、登出即失效、改密全量吊销、不入日志 |
| §6.2 字段口径 | `internal/model`，与服务端表字段同名同义 |
| §6.6 旁挂部署 | 不改 `hbbs`/`hbbr`，新增端口 21114 |
| R-12 攻击面 | 受信代理白名单、登录失败锁定、关闭自助注册、令牌密文与最短有效期 |
| R-14 字段漂移 | 两端共用 `session_id`；`DisallowUnknownFields` 让字段拼错立刻报错 |

---

## 许可

待定（由 RDLink 项目统一决定）。本服务不包含 RustDesk 的任何源码或二进制。

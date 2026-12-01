-- 0001_init.sql —— RDLink 控制台初始 schema
--
-- 字段口径严格对齐 PRD §6.2（唯一真源）。时间一律为**毫秒时间戳 INTEGER**。
-- 三点设计取舍：
--   1) session_record 主键取 (session_id, direction)：同一次会话会由控制端
--      (direction=0) 与被控端 (direction=1) 各上报一条，二者共享 session_id，
--      仅用 session_id 做主键会把两端记录互相覆盖，破坏 FR-11-8 的对齐能力。
--   2) 幂等：session_record 用 ON CONFLICT DO UPDATE（补传/修正），
--      login_record 用 idem_key 唯一约束（ON CONFLICT DO NOTHING），
--      保证离线补传不产生重复留痕（FR-11-7）。
--   3) 不在库里存任何凭据：口令只存 bcrypt 哈希；令牌只以 jti 记录吊销。

CREATE TABLE IF NOT EXISTS schema_version (
    version    INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL
);

-- ---------- 账号 ----------
CREATE TABLE IF NOT EXISTS account (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL,
    display_name  TEXT    NOT NULL DEFAULT '',
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL DEFAULT 'user',
    disabled      INTEGER NOT NULL DEFAULT 0,
    last_login_at INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_account_username ON account (username);
CREATE INDEX IF NOT EXISTS ix_account_role ON account (role);

-- ---------- 会话留痕（双端同构）----------
CREATE TABLE IF NOT EXISTS session_record (
    session_id          TEXT    NOT NULL,
    direction           INTEGER NOT NULL,
    account_id          INTEGER,
    controller_id       TEXT    NOT NULL,
    controller_platform TEXT    NOT NULL DEFAULT '',
    controlled_id       TEXT    NOT NULL,
    controlled_platform TEXT    NOT NULL DEFAULT '',
    controlled_hostname TEXT    NOT NULL DEFAULT '',
    link_type           INTEGER NOT NULL DEFAULT 0,
    started_at          INTEGER NOT NULL,
    ended_at            INTEGER,
    duration_ms         INTEGER,
    result              INTEGER NOT NULL,
    fail_reason         TEXT    NOT NULL DEFAULT '',
    local_ip_masked     TEXT    NOT NULL DEFAULT '',
    remote_ip_masked    TEXT    NOT NULL DEFAULT '',
    reporter_device_id  TEXT    NOT NULL DEFAULT '',
    received_at         INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL,
    PRIMARY KEY (session_id, direction)
);

-- 检索维度（对齐 PRD §6.2 索引，并按服务端查询场景补 reporter_device_id）
CREATE INDEX IF NOT EXISTS ix_session_started        ON session_record (started_at DESC);
CREATE INDEX IF NOT EXISTS ix_session_controlled     ON session_record (controlled_id, started_at DESC);
CREATE INDEX IF NOT EXISTS ix_session_controller     ON session_record (controller_id, started_at DESC);
CREATE INDEX IF NOT EXISTS ix_session_account        ON session_record (account_id, started_at DESC);
CREATE INDEX IF NOT EXISTS ix_session_reporter       ON session_record (reporter_device_id, started_at DESC);
CREATE INDEX IF NOT EXISTS ix_session_result         ON session_record (result, started_at DESC);

-- ---------- 登录留痕 ----------
CREATE TABLE IF NOT EXISTS login_record (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    idem_key       TEXT    NOT NULL,
    ts             INTEGER NOT NULL,
    account_id     INTEGER,
    account_name   TEXT    NOT NULL DEFAULT '',
    action         TEXT    NOT NULL,
    method         TEXT    NOT NULL DEFAULT '',
    result         INTEGER NOT NULL,
    fail_reason    TEXT    NOT NULL DEFAULT '',
    api_server     TEXT    NOT NULL DEFAULT '',
    device_id      TEXT    NOT NULL,
    my_id          TEXT    NOT NULL DEFAULT '',
    source_ip_masked TEXT  NOT NULL DEFAULT '',
    received_at    INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_login_idem     ON login_record (idem_key);
CREATE INDEX IF NOT EXISTS ix_login_ts              ON login_record (ts DESC);
CREATE INDEX IF NOT EXISTS ix_login_account         ON login_record (account_id, ts DESC);
CREATE INDEX IF NOT EXISTS ix_login_device          ON login_record (device_id, ts DESC);
CREATE INDEX IF NOT EXISTS ix_login_action          ON login_record (action, ts DESC);

-- ---------- 设备画像（由上报累积，不含任何凭据）----------
CREATE TABLE IF NOT EXISTS device (
    device_id    TEXT    PRIMARY KEY,
    my_id        TEXT    NOT NULL DEFAULT '',
    platform     TEXT    NOT NULL DEFAULT '',
    hostname     TEXT    NOT NULL DEFAULT '',
    first_seen_at INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    last_account  INTEGER,
    record_count  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_device_last_seen ON device (last_seen_at DESC);
CREATE INDEX IF NOT EXISTS ix_device_my_id     ON device (my_id);

-- ---------- 服务端审计事件 ----------
CREATE TABLE IF NOT EXISTS audit_event (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         INTEGER NOT NULL,
    event      TEXT    NOT NULL,
    actor_id   INTEGER,
    subject    TEXT    NOT NULL DEFAULT '',
    session_id TEXT    NOT NULL DEFAULT '',
    detail     TEXT    NOT NULL DEFAULT '',
    source_ip  TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_audit_ts      ON audit_event (ts DESC);
CREATE INDEX IF NOT EXISTS ix_audit_event   ON audit_event (event, ts DESC);

-- ---------- 令牌吊销（登出即失效，FR-11-10）----------
-- 只记录 jti 与过期时间，不存储令牌本身。
CREATE TABLE IF NOT EXISTS token_denylist (
    jti        TEXT    PRIMARY KEY,
    account_id INTEGER,
    revoked_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    reason     TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_denylist_expires ON token_denylist (expires_at);

-- ---------- 登录失败计数（防暴力破解，R-12）----------
CREATE TABLE IF NOT EXISTS login_attempt (
    username     TEXT    PRIMARY KEY,
    fail_count   INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    updated_at   INTEGER NOT NULL
);

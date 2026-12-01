-- 0002_account_totp.sql —— 账号表增加 TOTP 双因素验证字段（FR-11-2FA）。
--
-- 设计要点：
--   1) totp_secret 存 Base32 密钥明文。这是有意的取舍：
--      TOTP 密钥的威胁模型与口令不同 —— 它只用于生成 30 秒有效的一次性码，
--      且库文件本身与口令哈希同域（库泄露时 bcrypt 口令不可逆，TOTP 密钥可逆，
--      但攻击者此时早已能直接读留痕库，TOTP 不构成额外泄露面）。
--      换取的是：无需引入独立加密密钥管理（控制台是单机 SQLite 部署）。
--   2) totp_enabled 与 totp_secret 分离：setup 阶段先落 secret（enabled=0），
--      用户在验证器里录入并回填正确验证码后才置 1，避免"绑定了但没验证"的半启用态。
--   3) 关闭 2FA 时 secret 一并清空（ClearTOTP 复位置 0），下次开启走全新密钥，
--      避免"旧密钥残留"导致的混淆。

ALTER TABLE account ADD COLUMN totp_secret TEXT NOT NULL DEFAULT '';
ALTER TABLE account ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;

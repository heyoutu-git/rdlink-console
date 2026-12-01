package auth

// totp.go —— TOTP（RFC 6238）双因素验证（FR-11-2FA）。
//
// 刻意只用标准库手写实现（HMAC-SHA1 + Base32），不引入第三方 OTP 依赖：
//   - 算法本身只有几十行，且可用 RFC 6238 官方测试向量完整验证（见 totp_test.go）；
//   - 少一个依赖 = 少一个供应链面。
//
// 参数口径（与主流验证器 App 兼容）：
//   - HMAC-SHA1，30 秒步长，6 位数字，可接受 ±1 步时钟偏移；
//   - 密钥为 RFC 4648 Base32（无填充），20 字节随机 = 160 bit。
//
// 安全约定：
//   - VerifyTOTP 用 subtle.ConstantTimeCompare 做常量时间比较；
//   - 密钥只在生成/绑定响应中出现一次，不进日志（调用方保证）。

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// TOTPStepSeconds 是一个时间步的长度（RFC 6238 推荐 30 秒）。
	TOTPStepSeconds = 30
	// TOTPDigits 是验证码位数（6 位，兼容 Google Authenticator 等默认配置）。
	TOTPDigits = 6
	// TOTPWindow 是允许的时钟偏移步数（±1 = 前后各 30 秒）。
	TOTPWindow = 1
	// totpSecretBytes 是密钥的原始字节数（160 bit，与 RFC 4226 建议一致）。
	totpSecretBytes = 20
)

// b32NoPad 是无填充的标准 Base32 编码（验证器 App 手动输入的事实标准）。
var b32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret 生成新的 TOTP 密钥（Base32 无填充大写）。
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, totpSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("auth: 生成 TOTP 密钥失败: %w", err)
	}
	return b32NoPad.EncodeToString(buf), nil
}

// NormalizeTOTPSecret 规范化用户/库中保存的密钥：
// 去空白、去连字符、转大写、去填充。绑定阶段写库前与验证时统一走这里。
func NormalizeTOTPSecret(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == ' ' || r == '-' || r == '\t' || r == '\r' || r == '\n':
			continue
		case r == '=':
			continue
		default:
			b.WriteRune(r)
		}
	}
	return strings.ToUpper(b.String())
}

// totpCode 计算给定时间步的验证码（hotp(truncate(HMAC-SHA1(K, step)))）。
func totpCode(secretB32 string, step int64) (string, error) {
	key, err := b32NoPad.DecodeString(secretB32)
	if err != nil || len(key) == 0 {
		return "", fmt.Errorf("auth: TOTP 密钥不是合法 Base32: %w", err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	// RFC 4226 动态截断。
	offset := sum[len(sum)-1] & 0x0F
	value := (uint32(sum[offset])&0x7F)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	mod := uint32(1)
	for i := 0; i < TOTPDigits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", TOTPDigits, value%mod), nil
}

// Err2FAInvalid 表示验证码不正确或已过期（与凭据错误区分开，便于客户端提示）。
var Err2FAInvalid = errors.New("auth: 双重验证码无效")

// VerifyTOTP 校验验证码。
//
// 接受 now 所在步及前后各 TOTPWindow 步（共 2*Window+1 个候选），
// 任一匹配即通过；比较为常量时间。
// secret 允许带空白/小写（调用方也可先 NormalizeTOTPSecret）。
func VerifyTOTP(secret, code string, now time.Time) error {
	normalized := NormalizeTOTPSecret(secret)
	if len(normalized) == 0 {
		return fmt.Errorf("auth: %w（密钥为空）", Err2FAInvalid)
	}
	cleaned := strings.TrimSpace(code)
	if len(cleaned) != TOTPDigits {
		return fmt.Errorf("auth: %w（应为 %d 位数字）", Err2FAInvalid, TOTPDigits)
	}
	for _, r := range cleaned {
		if r < '0' || r > '9' {
			return fmt.Errorf("auth: %w（应为 %d 位数字）", Err2FAInvalid, TOTPDigits)
		}
	}

	step := now.Unix() / TOTPStepSeconds
	for delta := -int64(TOTPWindow); delta <= TOTPWindow; delta++ {
		candidate, err := totpCode(normalized, step+delta)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(cleaned)) == 1 {
			return nil
		}
	}
	return Err2FAInvalid
}

// TOTPURI 生成 otpauth:// 绑定 URI（验证器 App 扫码/手动录入用）。
//
// issuer 与 accountName 会被 URL 转义；label 采用 "issuer:account" 约定。
func TOTPURI(issuer, accountName, secretB32 string) string {
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
		url.PathEscape(issuer),
		url.PathEscape(accountName),
		url.QueryEscape(secretB32),
		url.QueryEscape(issuer),
		TOTPDigits,
		TOTPStepSeconds,
	)
}

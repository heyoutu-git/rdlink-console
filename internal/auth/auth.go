// Package auth 提供口令哈希与访问令牌的纯函数实现。
//
// 本包**不依赖存储层**，因此可独立单元测试。
// 安全约定（PRD §4.4 / FR-11-10）：
//   - 口令一律 bcrypt 哈希后存储，永不落明文、永不进日志；
//   - 令牌签名算法在签发与校验两侧都**显式锁定为 HS256**，
//     并对解析侧使用 WithValidMethods，杜绝 alg=none 与算法混淆攻击。
package auth

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/heyoutu-git/rdlink-console/internal/model"
)

// ErrInvalidCredentials 表示凭据不正确。
//
// 上层对外统一返回"用户名或口令错误"，不区分二者，避免账号枚举。
var ErrInvalidCredentials = errors.New("auth: 凭据无效")

// ErrInvalidToken 表示令牌无法通过校验（签名、过期、签发者或算法不符）。
var ErrInvalidToken = errors.New("auth: 令牌无效")

// ErrAccountDisabled 表示账号已被停用。
var ErrAccountDisabled = errors.New("auth: 账号已停用")

// ErrSelfRegisterDisabled 表示控制台未开放自助注册。
//
// 这是策略拒绝而非凭据错误：无论请求内容是否合法，
// 只要 RDLINK_CONSOLE_ALLOW_SELF_REGISTER 未开启就统一拒绝，
// 对外返回 403 error=self_register_disabled。
var ErrSelfRegisterDisabled = errors.New("auth: 自助注册未开放")

// Err2FARequired 表示账号已开启双重验证但本次请求未提供验证码。
//
// 这不是"凭据错误"：口令本身已通过校验，服务端要求补一步验证。
// 对外返回 401 error=2fa_required，客户端据此弹出验证码输入框。
var Err2FARequired = errors.New("auth: 需要双重验证码")

// ---- 口令 ----

// HashPassword 生成 bcrypt 哈希。cost 建议 12（见 config.AuthConfig.BcryptCost）。
func HashPassword(plain string, cost int) (string, error) {
	if plain == "" {
		return "", errors.New("auth: 口令不能为空")
	}
	if cost <= 0 {
		cost = bcrypt.DefaultCost
	}
	h, err := bcrypt.GenerateFromPassword([]byte(plain), cost)
	if err != nil {
		return "", fmt.Errorf("auth: 生成口令哈希失败: %w", err)
	}
	return string(h), nil
}

// VerifyPassword 校验明文口令与哈希是否匹配。
func VerifyPassword(hash, plain string) error {
	if hash == "" || plain == "" {
		return ErrInvalidCredentials
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)); err != nil {
		return ErrInvalidCredentials
	}
	return nil
}

// ---- 令牌 ----

// Claims 是访问令牌的载荷。
//
// 除标准声明外只携带展示所需的最小信息；**不放置任何凭据或密钥**。
type Claims struct {
	jwt.RegisteredClaims
	// Username 用于审计展示，等价于 subject 的可读形式。
	Username string `json:"uname,omitempty"`
	// Role 用于鉴权判断（admin / user）。
	Role string `json:"role,omitempty"`
}

// AccountID 把 subject 解析为账号 ID；解析失败返回 0。
func (c Claims) AccountID() int64 {
	if c.Subject == "" {
		return 0
	}
	id, err := strconv.ParseInt(c.Subject, 10, 64)
	if err != nil {
		return 0
	}
	return id
}

// IssuedAtMs 返回签发时间的毫秒时间戳；缺失返回 0。
func (c Claims) IssuedAtMs() int64 {
	if c.IssuedAt == nil {
		return 0
	}
	return c.IssuedAt.Time.UnixMilli()
}

// ExpiresAtMs 返回过期时间的毫秒时间戳；缺失返回 0。
func (c Claims) ExpiresAtMs() int64 {
	if c.ExpiresAt == nil {
		return 0
	}
	return c.ExpiresAt.Time.UnixMilli()
}

// Issuer 负责访问令牌的签发与校验。
type Issuer struct {
	secret []byte
	ttl    time.Duration
	name   string
	// now 可在测试中替换为固定时钟，生产环境使用 time.Now。
	now func() time.Time
}

// IssuerOption 用于定制 Issuer 的可选行为。
type IssuerOption func(*Issuer)

// WithClock 覆盖令牌的时间源。
//
// 生产环境不应使用（默认即 time.Now）；它存在的原因是：
// 业务层已通过 Deps.Now 注入统一时钟，若令牌签发仍走 time.Now，
// 会导致 iat / exp 与留痕记录的时间戳来自两个不同的时钟，
// 在"按 iat 判断令牌是否已全量吊销"的场景下产生难以复现的偏差。
func WithClock(now func() time.Time) IssuerOption {
	return func(i *Issuer) {
		if now != nil {
			i.now = now
		}
	}
}

// NewIssuer 构造令牌签发器。secret 为空或过短时返回错误。
func NewIssuer(secret []byte, ttl time.Duration, issuer string, opts ...IssuerOption) (*Issuer, error) {
	if len(secret) < 32 {
		return nil, fmt.Errorf("auth: 令牌签名密钥至少需要 32 字节，当前 %d", len(secret))
	}
	if ttl <= 0 {
		return nil, errors.New("auth: 令牌有效期必须为正")
	}
	if issuer == "" {
		issuer = "rdlink-console"
	}
	inst := &Issuer{secret: secret, ttl: ttl, name: issuer, now: time.Now}
	for _, opt := range opts {
		opt(inst)
	}
	return inst, nil
}

// TTL 返回令牌有效期。
func (i *Issuer) TTL() time.Duration { return i.ttl }

// Issue 为账号签发访问令牌，同时返回该令牌的 jti（吊销时使用）。
func (i *Issuer) Issue(acc *model.Account) (token string, expiresAtMs int64, jti string, err error) {
	if acc == nil || acc.ID <= 0 {
		return "", 0, "", errors.New("auth: 账号无效，无法签发令牌")
	}
	now := i.now()
	jti, err = RandomID()
	if err != nil {
		return "", 0, "", err
	}
	exp := now.Add(i.ttl)

	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    i.name,
			Subject:   strconv.FormatInt(acc.ID, 10),
			ID:        jti,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
		Username: acc.Username,
		Role:     acc.Role,
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(i.secret)
	if err != nil {
		return "", 0, "", fmt.Errorf("auth: 签发令牌失败: %w", err)
	}
	return signed, exp.UnixMilli(), jti, nil
}

// Parse 校验并解析令牌。
//
// 校验项：签名算法必须为 HS256、签发者匹配、过期时间存在且未过期、subject 合法。
//
// 时间校验显式使用 i.now（而非 jwt 库内部的 time.Now），
// 与签发端保持同一时间源；否则注入时钟的场景下会出现
// "刚签发的令牌立刻判定过期"这类不一致。
func (i *Issuer) Parse(raw string) (*Claims, error) {
	claims := &Claims{}
	parsed, err := jwt.ParseWithClaims(raw, claims,
		func(t *jwt.Token) (any, error) {
			if t.Method == nil || t.Method.Alg() != jwt.SigningMethodHS256.Alg() {
				return nil, fmt.Errorf("%w: 签名算法不被接受", ErrInvalidToken)
			}
			return i.secret, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(i.name),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(i.now),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	if !parsed.Valid {
		return nil, ErrInvalidToken
	}
	if claims.AccountID() <= 0 {
		return nil, fmt.Errorf("%w: subject 非法", ErrInvalidToken)
	}
	return claims, nil
}

// RandomID 生成 32 位十六进制随机标识，用于 jti。
//
// 使用 crypto/rand，避免 math/rand 的可预测性。
func RandomID() (string, error) {
	var buf [16]byte
	if _, err := cryptoRandRead(buf[:]); err != nil {
		return "", fmt.Errorf("auth: 生成随机标识失败: %w", err)
	}
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, len(buf)*2)
	for _, b := range buf {
		out = append(out, hexdigits[b>>4], hexdigits[b&0x0f])
	}
	return string(out), nil
}

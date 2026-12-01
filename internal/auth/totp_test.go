package auth

// totp_test.go —— TOTP 实现的可信度来源是 RFC 6238 官方测试向量：
//
//	密钥 = ASCII "12345678901234567890"（即 Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ），
//	8 位向量见 RFC 6238 附录 B；6 位码 = 8 位码的末 6 位（动态截断相同）。
//
// 另外覆盖：±1 窗口接受 / ±2 拒绝、格式校验、常量时间比较不可测但路径覆盖、
// 密钥规范化（空白/大小写/填充）、otpauth URI 形状。

import (
	"strings"
	"testing"
	"time"
)

const rfcSecretB32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

// rfc6238Cases 来自 RFC 6238 附录 B（SHA1，8 位）取末 6 位。
var rfc6238Cases = []struct {
	unix int64
	code string
}{
	{59, "287082"},
	{1111111109, "081804"},
	{1111111111, "050471"}, // 8 位 14050471 的末 6 位
	{1234567890, "005924"},
	{2000000000, "279037"},
}

func TestVerifyTOTP_RFC6238Vectors(t *testing.T) {
	for _, c := range rfc6238Cases {
		now := time.Unix(c.unix, 0)
		if err := VerifyTOTP(rfcSecretB32, c.code, now); err != nil {
			t.Errorf("t=%d code=%s: 应通过: %v", c.unix, c.code, err)
		}
	}
}

func TestVerifyTOTP_Window(t *testing.T) {
	// 当前码在 t=59 是 287082；t=89（下一）与 t=29（上一）也应接受。
	for _, ts := range []int64{29, 59, 89} {
		if err := VerifyTOTP(rfcSecretB32, "287082", time.Unix(ts, 0)); err != nil {
			t.Errorf("±1 窗口内 t=%d 应通过: %v", ts, err)
		}
	}
	// t=119（偏 2 步）必须拒绝。
	if err := VerifyTOTP(rfcSecretB32, "287082", time.Unix(119, 0)); err == nil {
		t.Error("偏移 2 步应拒绝")
	}
}

func TestVerifyTOTP_RejectBadInput(t *testing.T) {
	now := time.Unix(59, 0)
	cases := []struct {
		name string
		code string
	}{
		{"空串", ""},
		{"缺位", "28708"},
		{"超位", "2870821"},
		{"非数字", "28708a"},
		{"错误码", "000000"},
	}
	for _, c := range cases {
		if err := VerifyTOTP(rfcSecretB32, c.code, now); err == nil {
			t.Errorf("%s 应拒绝", c.name)
		}
	}
	if err := VerifyTOTP("", "287082", now); err == nil {
		t.Error("空密钥应拒绝")
	}
	if err := VerifyTOTP("!!not-base32!!", "287082", now); err == nil {
		t.Error("非法 Base32 密钥应拒绝")
	}
}

func TestVerifyTOTP_SecretNormalization(t *testing.T) {
	// 小写 + 每四位空格 + 填充符，都应被规范化后接受。
	messy := "gezd gnbv gy3t qojq gezd gnbv gy3t qojq"
	now := time.Unix(59, 0)
	if err := VerifyTOTP(messy, "287082", now); err != nil {
		t.Errorf("规范化后应通过: %v", err)
	}
	if got := NormalizeTOTPSecret(messy); got != rfcSecretB32 {
		t.Errorf("NormalizeTOTPSecret = %s, want %s", got, rfcSecretB32)
	}
}

func TestGenerateTOTPSecret(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 16; i++ {
		s, err := GenerateTOTPSecret()
		if err != nil {
			t.Fatalf("生成失败: %v", err)
		}
		if len(s) != 32 { // 20 字节 → 32 个 Base32 字符（无填充）
			t.Fatalf("密钥长度 = %d, want 32", len(s))
		}
		if strings.ContainsAny(s, "0189") { // Base32 标准字母表不含 0/1/8/9
			t.Fatalf("密钥含非 Base32 字符: %s", s)
		}
		if seen[s] {
			t.Fatal("密钥重复")
		}
		seen[s] = true
	}
}

func TestTOTPURI(t *testing.T) {
	uri := TOTPURI("RDLink Console", "admin@example.com", rfcSecretB32)
	for _, want := range []string{
		// url.PathEscape 不转义 @（path 合法字符），只转义空格。
		"otpauth://totp/RDLink%20Console:admin@example.com",
		"secret=" + rfcSecretB32,
		"issuer=RDLink+Console",
		"digits=6",
		"period=30",
	} {
		if !strings.Contains(uri, want) {
			t.Errorf("URI 缺少 %s: %s", want, uri)
		}
	}
}

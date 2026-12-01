package service_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/heyoutu-git/rdlink-console/internal/auth"
	"github.com/heyoutu-git/rdlink-console/internal/config"
	"github.com/heyoutu-git/rdlink-console/internal/model"
	"github.com/heyoutu-git/rdlink-console/internal/service"
	"github.com/heyoutu-git/rdlink-console/internal/store"
)

// env 是测试环境：真实 SQLite（临时目录）+ 固定时钟 + 快速 bcrypt。
type env struct {
	svc   service.Service
	store *store.Store
	// clock 与注入业务层的时钟是同一个实例，测试推进时间时业务层同步感知。
	clock *atomicClock
}

// atomicClock 提供可控的毫秒时钟，避免测试依赖真实时间。
type atomicClock struct{ ms int64 }

func (c *atomicClock) Now() time.Time { return time.UnixMilli(c.ms) }
func (c *atomicClock) Advance(d time.Duration) {
	c.ms += d.Milliseconds()
}

// newEnv 构造测试环境；可选的 cfgMutators 在业务层装配前定制配置
// （如打开 AllowSelfRegister），不改变默认场景的行为。
func newEnv(t *testing.T, cfgMutators ...func(*config.Config)) *env {
	t.Helper()
	ctx := context.Background()

	st, err := store.Open(ctx, store.Options{
		DSN:          filepath.Join(t.TempDir(), "test.db"),
		MaxOpenConns: 1, // SQLite 单连接避免写锁竞争，测试更稳定
		BusyTimeout:  5 * time.Second,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("打开测试数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := &config.Config{
		Auth: config.AuthConfig{
			BcryptCost:   bcrypt.MinCost, // 测试用最低强度，换取速度
			TokenTTL:     time.Hour,
			Issuer:       "test",
			LoginMaxFail: 3,
			LoginLockFor: 15 * time.Minute,
		},
		Audit: config.AuditConfig{
			MaskIP:               true,
			SessionRetentionDays: 365,
			LoginRetentionDays:   365,
			MaxSessionRows:       10000,
			MaxLoginRows:         10000,
		},
	}

	// 以当前真实时间为基准建立可控时钟，避免与 jwt 的时间精度假设耦合。
	clock := &atomicClock{ms: time.Now().UnixMilli()}
	for _, m := range cfgMutators {
		if m != nil {
			m(cfg)
		}
	}
	// 令牌签发同样使用注入时钟，保证 iat / exp 与业务时间戳同源。
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("s"), 40), time.Hour, "test", auth.WithClock(clock.Now))
	if err != nil {
		t.Fatalf("构造令牌签发器失败: %v", err)
	}

	svc, err := service.New(service.Deps{
		Store:  st,
		Issuer: issuer,
		Cfg:    cfg,
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    clock.Now,
	})
	if err != nil {
		t.Fatalf("装配业务层失败: %v", err)
	}
	return &env{svc: svc, store: st, clock: clock}
}

// meta 返回一个带来源 IP 与设备标识的请求上下文。
func meta() service.RequestMeta {
	return service.RequestMeta{SourceIP: "112.17.241.177", DeviceID: "dev-1", MyID: "1262893008"}
}

// sampleSession 返回一条合法会话上报项。
func sampleSession(id string) model.SessionReportItem {
	return model.SessionReportItem{
		SessionID:          id,
		Direction:          0,
		ControllerID:       "1262893008",
		ControllerPlatform: "android",
		ControlledID:       "306503597",
		ControlledPlatform: "windows",
		ControlledHostname: "DESKTOP-TEST",
		LinkType:           1,
		StartedAt:          1758300000000,
		Result:             0,
		DeviceID:           "dev-1",
	}
}

// countSessions 查询当前会话记录总数。
func countSessions(t *testing.T, e *env) int64 {
	t.Helper()
	resp, err := e.svc.Query().Sessions(context.Background(), model.SessionQuery{})
	if err != nil {
		t.Fatalf("查询会话失败: %v", err)
	}
	return resp.Total
}

func TestReportSessions_Idempotent(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	item := sampleSession("sess-idem-1")

	first, err := e.svc.Audit().ReportSessions(ctx, []model.SessionReportItem{item}, meta())
	if err != nil {
		t.Fatalf("首次上报失败: %v", err)
	}
	if first.Results[0].Status != model.StatusCreated {
		t.Fatalf("首次上报状态应为 created，实际 %s", first.Results[0].Status)
	}

	second, err := e.svc.Audit().ReportSessions(ctx, []model.SessionReportItem{item}, meta())
	if err != nil {
		t.Fatalf("重复上报失败: %v", err)
	}
	if second.Results[0].Status != model.StatusUpdated {
		t.Fatalf("重复上报状态应为 updated，实际 %s", second.Results[0].Status)
	}
	if n := countSessions(t, e); n != 1 {
		t.Fatalf("重复上报不应新增记录，实际总数 %d", n)
	}
}

func TestReportSessions_SecondReportMergesEndedAt(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	// 第一次：会话开始即落库（先写后连），尚无结束时间。
	start := sampleSession("sess-merge-1")
	if _, err := e.svc.Audit().ReportSessions(ctx, []model.SessionReportItem{start}, meta()); err != nil {
		t.Fatalf("会话开始上报失败: %v", err)
	}

	// 第二次：只补结束信息，不应把已有字段抹掉。
	finish := sampleSession("sess-merge-1")
	ended := int64(1758300060000)
	dur := int64(60000)
	finish.EndedAt = &ended
	finish.DurationMs = &dur
	finish.Result = 0
	finish.ControllerPlatform = "" // 故意留空，不应覆盖已有平台
	if _, err := e.svc.Audit().ReportSessions(ctx, []model.SessionReportItem{finish}, meta()); err != nil {
		t.Fatalf("会话结束上报失败: %v", err)
	}

	resp, err := e.svc.Query().Sessions(ctx, model.SessionQuery{SessionID: "sess-merge-1"})
	if err != nil {
		t.Fatalf("查询会话失败: %v", err)
	}
	if len(resp.Items) != 1 {
		t.Fatalf("期望 1 条记录，实际 %d", len(resp.Items))
	}
	got := resp.Items[0]
	if got.EndedAt == nil || *got.EndedAt != ended {
		t.Errorf("ended_at 未被合并: %+v", got.EndedAt)
	}
	if got.DurationMs == nil || *got.DurationMs != dur {
		t.Errorf("duration_ms 未被合并: %+v", got.DurationMs)
	}
	if got.ControllerPlatform != "android" {
		t.Errorf("空值覆盖了已有平台字段: %q", got.ControllerPlatform)
	}
}

func TestReportSessions_DualSideAligned(t *testing.T) {
	// FR-11-8：同一次会话由两端各报一条，共享 session_id 但 direction 不同，
	// 必须能共存（这正是主键取 (session_id, direction) 的原因）。
	e := newEnv(t)
	ctx := context.Background()

	outbound := sampleSession("sess-dual-1")
	outbound.Direction = int(model.DirectionOutbound)

	inbound := sampleSession("sess-dual-1")
	inbound.Direction = int(model.DirectionInbound)

	if _, err := e.svc.Audit().ReportSessions(ctx, []model.SessionReportItem{outbound, inbound}, meta()); err != nil {
		t.Fatalf("双端上报失败: %v", err)
	}
	if n := countSessions(t, e); n != 2 {
		t.Fatalf("双端记录应共存为 2 条，实际 %d", n)
	}
}

func TestReportSessions_PartialReject(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	good := sampleSession("sess-ok-1")
	bad := sampleSession("")
	bad.Direction = 9 // 非法

	resp, err := e.svc.Audit().ReportSessions(ctx, []model.SessionReportItem{good, bad}, meta())
	if err != nil {
		t.Fatalf("部分非法不应导致整批失败: %v", err)
	}
	if resp.Summary.Created != 1 || resp.Summary.Rejected != 1 {
		t.Fatalf("汇总不符合预期: %+v", resp.Summary)
	}
	if resp.Results[1].Status != model.StatusRejected || resp.Results[1].Error == "" {
		t.Error("被拒绝的条目应带可读原因")
	}
	if n := countSessions(t, e); n != 1 {
		t.Fatalf("仅应有 1 条入库，实际 %d", n)
	}
}

func TestReportSessions_RejectsEmptyAndOversized(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	if _, err := e.svc.Audit().ReportSessions(ctx, nil, meta()); !errors.Is(err, service.ErrEmptyBatch) {
		t.Errorf("空批量应返回 ErrEmptyBatch，实际 %v", err)
	}
	items := make([]model.SessionReportItem, model.MaxBatchItems+1)
	if _, err := e.svc.Audit().ReportSessions(ctx, items, meta()); !errors.Is(err, service.ErrBatchTooLarge) {
		t.Errorf("超限批量应返回 ErrBatchTooLarge，实际 %v", err)
	}
}

func TestReportSessions_ServerSideIPMask(t *testing.T) {
	// 客户端漏做打码时，服务端必须兜底（FR-11-4）。
	e := newEnv(t)
	ctx := context.Background()

	item := sampleSession("sess-ip-1")
	item.LocalIP = "112.17.241.177"
	item.RemoteIP = "39.170.25.165"
	if _, err := e.svc.Audit().ReportSessions(ctx, []model.SessionReportItem{item}, meta()); err != nil {
		t.Fatalf("上报失败: %v", err)
	}

	resp, err := e.svc.Query().Sessions(ctx, model.SessionQuery{SessionID: "sess-ip-1"})
	if err != nil {
		t.Fatalf("查询失败: %v", err)
	}
	got := resp.Items[0]
	if strings.Contains(got.LocalIPMasked, "241.177") || strings.Contains(got.RemoteIPMasked, "25.165") {
		t.Errorf("服务端未兜底打码: local=%q remote=%q", got.LocalIPMasked, got.RemoteIPMasked)
	}
}

func TestLogin_SuccessAndFailureAreBothRecorded(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	if _, _, err := e.svc.Account().Bootstrap(ctx); err != nil {
		t.Fatalf("引导创建管理员失败: %v", err)
	}
	// 测试环境未配置引导账号，直接创建。
	if _, err := e.svc.Account().CreateAccount(ctx, "alice", "Alice", "AlicePassword!2026", "admin"); err != nil {
		t.Fatalf("创建账号失败: %v", err)
	}

	// 失败登录
	if _, err := e.svc.Account().Login(ctx, &model.LoginRequest{
		Username: "alice", Password: "wrong-password", DeviceID: "dev-1",
	}, meta()); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("错误口令应返回 ErrInvalidCredentials，实际 %v", err)
	}

	// 成功登录
	e.clock.Advance(time.Second)
	if _, err := e.svc.Account().Login(ctx, &model.LoginRequest{
		Username: "alice", Password: "AlicePassword!2026", DeviceID: "dev-1",
	}, meta()); err != nil {
		t.Fatalf("正确口令登录失败: %v", err)
	}

	logs, err := e.svc.Query().Logins(ctx, model.LoginQuery{})
	if err != nil {
		t.Fatalf("查询登录留痕失败: %v", err)
	}
	var sawFail, sawOK bool
	for _, rec := range logs.Items {
		switch rec.Action {
		case model.LoginActionLoginFail:
			sawFail = true
		case model.LoginActionLogin:
			sawOK = true
		}
		// 口令绝不能出现在留痕中。
		if strings.Contains(rec.FailReason, "AlicePassword") || strings.Contains(rec.AccountName, "AlicePassword") {
			t.Fatal("登录留痕中出现口令明文")
		}
	}
	if !sawFail || !sawOK {
		t.Fatalf("登录留痕不完整: fail=%v ok=%v", sawFail, sawOK)
	}
}

func TestLogin_LockAfterRepeatedFailures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	if _, err := e.svc.Account().CreateAccount(ctx, "bob", "Bob", "BobPassword!2026", "user"); err != nil {
		t.Fatalf("创建账号失败: %v", err)
	}

	// LoginMaxFail=3：连续 3 次失败后进入锁定。
	for i := 0; i < 3; i++ {
		e.clock.Advance(time.Second)
		_, _ = e.svc.Account().Login(ctx, &model.LoginRequest{
			Username: "bob", Password: "bad", DeviceID: "dev-1",
		}, meta())
	}
	// 锁定后即使口令正确也应被拒绝。
	e.clock.Advance(time.Second)
	_, err := e.svc.Account().Login(ctx, &model.LoginRequest{
		Username: "bob", Password: "BobPassword!2026", DeviceID: "dev-1",
	}, meta())
	if !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("锁定期间应拒绝登录，实际 %v", err)
	}
}

func TestLogout_RevokesToken(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	if _, err := e.svc.Account().CreateAccount(ctx, "carol", "Carol", "CarolPassword!2026", "user"); err != nil {
		t.Fatalf("创建账号失败: %v", err)
	}
	resp, err := e.svc.Account().Login(ctx, &model.LoginRequest{
		Username: "carol", Password: "CarolPassword!2026", DeviceID: "dev-1",
	}, meta())
	if err != nil {
		t.Fatalf("登录失败: %v", err)
	}
	if _, _, err := e.svc.Account().Authenticate(ctx, resp.Token); err != nil {
		t.Fatalf("登出前令牌应有效: %v", err)
	}

	_, claims, err := e.svc.Account().Authenticate(ctx, resp.Token)
	if err != nil {
		t.Fatalf("解析令牌失败: %v", err)
	}
	if err := e.svc.Account().Logout(ctx, claims, meta()); err != nil {
		t.Fatalf("登出失败: %v", err)
	}
	if _, _, err := e.svc.Account().Authenticate(ctx, resp.Token); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("登出后令牌应失效，实际 %v", err)
	}
}

func TestChangePassword_InvalidatesExistingTokens(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	if _, err := e.svc.Account().CreateAccount(ctx, "dave", "Dave", "DavePassword!2026", "user"); err != nil {
		t.Fatalf("创建账号失败: %v", err)
	}
	resp, err := e.svc.Account().Login(ctx, &model.LoginRequest{
		Username: "dave", Password: "DavePassword!2026", DeviceID: "dev-1",
	}, meta())
	if err != nil {
		t.Fatalf("登录失败: %v", err)
	}
	acc, _, err := e.svc.Account().Authenticate(ctx, resp.Token)
	if err != nil {
		t.Fatalf("解析令牌失败: %v", err)
	}

	// 令牌 iat 与业务时钟同源；时钟前进后改密，旧令牌必须立即失效。
	e.clock.Advance(2 * time.Second)
	if err := e.svc.Account().ChangePassword(ctx, acc.ID, "DavePassword!2026", "DaveNewPassword!2026"); err != nil {
		t.Fatalf("修改口令失败: %v", err)
	}
	revokedAt, err := e.store.AccountRevokedAfter(ctx, acc.ID)
	if err != nil {
		t.Fatalf("查询全量吊销时间失败: %v", err)
	}
	if revokedAt == 0 {
		t.Fatal("全量吊销标记未写入数据库")
	}
	if _, _, err := e.svc.Account().Authenticate(ctx, resp.Token); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("改密后旧令牌应失效，实际 %v", err)
	}
}

func TestExportSessions_GuardsCSVInjection(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	item := sampleSession("sess-csv-1")
	item.Result = int(model.ResultFailure)
	item.FailReason = `=cmd|' /C calc'!A0` // 典型 CSV 公式注入载荷
	if _, err := e.svc.Audit().ReportSessions(ctx, []model.SessionReportItem{item}, meta()); err != nil {
		t.Fatalf("上报失败: %v", err)
	}

	res, err := e.svc.Query().ExportSessions(ctx, model.SessionQuery{}, service.FormatCSV)
	if err != nil {
		t.Fatalf("导出失败: %v", err)
	}
	body := string(res.Data)
	if !strings.Contains(body, "'=cmd") {
		t.Error("CSV 公式注入未被转义（应以单引号前缀中和）")
	}
	if !strings.HasPrefix(body, "\ufeff") {
		t.Error("CSV 应带 UTF-8 BOM 以便 Excel 正确识别中文")
	}
	if !strings.Contains(body, "session_id") {
		t.Error("CSV 缺少表头")
	}
}

func TestExportSessions_JSONHasNoSecret(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, err := e.svc.Audit().ReportSessions(ctx,
		[]model.SessionReportItem{sampleSession("sess-json-1")}, meta()); err != nil {
		t.Fatalf("上报失败: %v", err)
	}

	res, err := e.svc.Query().ExportSessions(ctx, model.SessionQuery{}, service.FormatJSON)
	if err != nil {
		t.Fatalf("导出失败: %v", err)
	}
	body := string(res.Data)
	for _, banned := range []string{"password", "token", "secret", "private_key"} {
		if strings.Contains(strings.ToLower(body), banned) {
			t.Errorf("JSON 导出中包含敏感字段名 %q", banned)
		}
	}
}

func TestExport_RejectsUnknownFormat(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.Query().ExportSessions(context.Background(), model.SessionQuery{}, service.ExportFormat("xml")); err == nil {
		t.Fatal("未知导出格式应被拒绝")
	}
}

func TestStats_Aggregates(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	direct := sampleSession("sess-st-1")
	relay := sampleSession("sess-st-2")
	relay.LinkType = int(model.LinkRelay)
	relay.Result = int(model.ResultInterrupted)
	ended := int64(1758300010000)
	relay.EndedAt = &ended
	dur := int64(10000)
	relay.DurationMs = &dur

	if _, err := e.svc.Audit().ReportSessions(ctx,
		[]model.SessionReportItem{direct, relay}, meta()); err != nil {
		t.Fatalf("上报失败: %v", err)
	}

	st, err := e.svc.Query().Stats(ctx, model.SessionQuery{})
	if err != nil {
		t.Fatalf("统计失败: %v", err)
	}
	if st.Total != 2 || st.DirectCount != 1 || st.RelayCount != 1 || st.Interrupted != 1 {
		t.Fatalf("统计结果不符合预期: %+v", st)
	}
}

func TestCleanup_RemovesOldRecords(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	old := sampleSession("sess-old-1")
	old.StartedAt = time.Now().AddDate(0, 0, -400).UnixMilli()
	if _, err := e.svc.Audit().ReportSessions(ctx, []model.SessionReportItem{old}, meta()); err != nil {
		t.Fatalf("上报失败: %v", err)
	}
	if n := countSessions(t, e); n != 1 {
		t.Fatalf("准备数据失败，总数 %d", n)
	}

	// 保留 365 天：400 天前的记录应被清除。
	stats, err := e.store.Cleanup(ctx, store.RetentionPolicy{SessionDays: 365}, time.Now())
	if err != nil {
		t.Fatalf("清理失败: %v", err)
	}
	if stats.SessionsDeleted != 1 {
		t.Fatalf("应删除 1 条过期记录，实际 %d", stats.SessionsDeleted)
	}
	if n := countSessions(t, e); n != 0 {
		t.Fatalf("清理后仍有 %d 条记录", n)
	}
}

// TestRegister_DisabledByDefault 默认配置下自助注册必须被策略拒绝。
func TestRegister_DisabledByDefault(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	_, err := e.svc.Account().Register(ctx, &model.RegisterRequest{
		Username: "newuser", Password: "NewUserPassword!2026",
	}, meta())
	if !errors.Is(err, auth.ErrSelfRegisterDisabled) {
		t.Fatalf("默认关闭时应返回 ErrSelfRegisterDisabled，实际 %v", err)
	}
	// 被拒绝的注册不能产生任何账号。
	n, err := e.store.CountAccounts(ctx)
	if err != nil {
		t.Fatalf("统计账号失败: %v", err)
	}
	if n != 0 {
		t.Fatalf("被拒绝的注册不应创建账号，实际 %d 个", n)
	}
}

// TestRegister_OpenFlow 开启开关后的完整注册链路：
// 注册成功即登录（返回可用令牌）→ 角色恒为 user → 重复注册冲突 →
// 弱口令与非法用户名被拒绝 → 登录留痕落库。
func TestRegister_OpenFlow(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Auth.AllowSelfRegister = true })
	ctx := context.Background()

	resp, err := e.svc.Account().Register(ctx, &model.RegisterRequest{
		Username: "carol", DisplayName: "Carol", Password: "CarolPassword!2026",
	}, meta())
	if err != nil {
		t.Fatalf("自助注册失败: %v", err)
	}
	if resp.Token == "" || resp.Account.Username != "carol" {
		t.Fatalf("注册响应缺少令牌或账号信息: %+v", resp.Account)
	}
	if resp.Account.Role != "user" {
		t.Fatalf("自助注册角色必须为 user，实际 %q", resp.Account.Role)
	}
	// 令牌必须真实可用。
	acc, _, err := e.svc.Account().Authenticate(ctx, resp.Token)
	if err != nil {
		t.Fatalf("注册返回的令牌应能通过认证: %v", err)
	}
	if acc.Username != "carol" {
		t.Fatalf("令牌对应账号不符: %q", acc.Username)
	}
	// 注册即登录：登录留痕应有 success 记录。
	logs, err := e.svc.Query().Logins(ctx, model.LoginQuery{})
	if err != nil {
		t.Fatalf("查询登录留痕失败: %v", err)
	}
	var sawLogin bool
	for _, rec := range logs.Items {
		if rec.Action == model.LoginActionLogin && rec.Result == model.ResultSuccess {
			sawLogin = true
		}
	}
	if !sawLogin {
		t.Fatal("注册后应留下一条成功的登录留痕")
	}

	// 重复注册：用户名冲突。
	e.clock.Advance(time.Second)
	if _, err := e.svc.Account().Register(ctx, &model.RegisterRequest{
		Username: "carol", Password: "AnotherPassword!2026",
	}, meta()); err == nil || !strings.Contains(err.Error(), "已被占用") {
		t.Fatalf("重复注册应提示用户名被占用，实际 %v", err)
	}

	// 弱口令被拒绝。
	e.clock.Advance(time.Second)
	if _, err := e.svc.Account().Register(ctx, &model.RegisterRequest{
		Username: "dave", Password: "short",
	}, meta()); err == nil || !strings.Contains(err.Error(), "12") {
		t.Fatalf("弱口令应被拒绝并提示最少 12 字符，实际 %v", err)
	}

	// 非法用户名字符被拒绝。
	e.clock.Advance(time.Second)
	if _, err := e.svc.Account().Register(ctx, &model.RegisterRequest{
		Username: "bad name!", Password: "ValidPassword!2026",
	}, meta()); err == nil {
		t.Fatal("含空格与感叹号的用户名应被拒绝")
	}
}

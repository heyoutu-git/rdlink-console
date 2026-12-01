// Command rdlink-console 是 RDLink 自托管控制台服务端。
//
// 它**旁挂**在现有 hbbs/hbbr 之侧，不参与 RustDesk 协议链路，
// 只提供账号登录与双端连接留痕的集中存储与检索（PRD FR-11 / §6.6）。
//
// 用法：
//
//	rdlink-console              # 按环境变量启动
//	rdlink-console -version     # 打印版本
//	rdlink-console -check-config# 只校验配置后退出
//
// 全部配置来自环境变量，说明见 deploy/env.example。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/heyoutu-git/rdlink-console/internal/auth"
	"github.com/heyoutu-git/rdlink-console/internal/config"
	"github.com/heyoutu-git/rdlink-console/internal/httpapi"
	"github.com/heyoutu-git/rdlink-console/internal/logging"
	"github.com/heyoutu-git/rdlink-console/internal/service"
	"github.com/heyoutu-git/rdlink-console/internal/store"
)

// version 由构建脚本通过 -ldflags "-X main.version=..." 注入。
var version = "dev"

func main() {
	if err := run(); err != nil {
		// 启动期错误直接写到 stderr：此时日志系统可能尚未就绪。
		fmt.Fprintf(os.Stderr, "rdlink-console 启动失败: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		showVersion = flag.Bool("version", false, "打印版本后退出")
		checkConfig = flag.Bool("check-config", false, "仅校验配置后退出")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("rdlink-console %s\n", version)
		return nil
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("配置校验未通过:\n%w", err)
	}
	if *checkConfig {
		fmt.Println("配置校验通过")
		return nil
	}

	log := logging.New(os.Stdout, cfg.Log.Level, cfg.Log.Format, cfg.Log.AddSource)
	log.Info("rdlink-console 启动中", "version", version, "listen", cfg.Server.Listen)

	// 信号驱动的根上下文：Ctrl+C / SIGTERM 会取消它，触发优雅关闭。
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, store.Options{
		DSN:          cfg.DB.DSN,
		MaxOpenConns: cfg.DB.MaxOpenConns,
		BusyTimeout:  cfg.DB.BusyTimeout,
		Logger:       log,
	})
	if err != nil {
		return err
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			log.Error("关闭数据库失败", "err", cerr)
		}
	}()

	issuer, err := auth.NewIssuer(cfg.Auth.JWTSecret, cfg.Auth.TokenTTL, cfg.Auth.Issuer)
	if err != nil {
		return err
	}

	svc, err := service.New(service.Deps{
		Store:  st,
		Issuer: issuer,
		Cfg:    cfg,
		Log:    log,
	})
	if err != nil {
		return err
	}

	created, generatedPassword, err := svc.Account().Bootstrap(ctx)
	if err != nil {
		return err
	}
	if created && generatedPassword != "" {
		printBootstrapPassword(cfg.Auth.BootstrapAdminUser, generatedPassword)
	}

	// 后台保留期清理：启动时先跑一次，之后按配置间隔执行。
	go runCleanup(ctx, st, cfg, log)

	router, err := httpapi.NewRouter(httpapi.RouterDeps{
		Service: svc,
		Config:  cfg,
		Log:     log,
		Version: version,
	})
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           router,
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout,
		ReadTimeout:       cfg.Server.ReadTimeout,
		WriteTimeout:      cfg.Server.WriteTimeout,
		IdleTimeout:       cfg.Server.IdleTimeout,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	serveErr := make(chan error, 1)
	go func() {
		log.Info("HTTP 服务已就绪", "addr", cfg.Server.Listen)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
			return
		}
		serveErr <- nil
	}()

	select {
	case <-ctx.Done():
		log.Info("收到退出信号，开始优雅关闭")
	case err := <-serveErr:
		if err != nil {
			return fmt.Errorf("HTTP 服务异常退出: %w", err)
		}
		return nil
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("优雅关闭未在 %s 内完成: %w", cfg.Server.ShutdownTimeout, err)
	}
	// 等待服务端 goroutine 收尾，避免进程退出时仍有在途日志。
	if err := <-serveErr; err != nil {
		return err
	}
	log.Info("服务已退出")
	return nil
}

// runCleanup 周期性执行保留期清理（PRD §6.7）。
//
// 退出路径由 ctx 保证：ctx 取消即返回，不会泄漏 goroutine。
func runCleanup(ctx context.Context, st *store.Store, cfg *config.Config, log *slog.Logger) {
	policy := store.RetentionPolicy{
		SessionDays:    cfg.Audit.SessionRetentionDays,
		LoginDays:      cfg.Audit.LoginRetentionDays,
		AuditDays:      180,
		MaxSessionRows: cfg.Audit.MaxSessionRows,
		MaxLoginRows:   cfg.Audit.MaxLoginRows,
		MaxAuditRows:   5000,
	}

	runOnce := func() {
		stats, err := st.Cleanup(ctx, policy, time.Now())
		if err != nil {
			log.Error("留痕清理失败", "err", err)
			return
		}
		if stats.Total() > 0 {
			log.Info("留痕清理完成",
				"sessions", stats.SessionsDeleted,
				"logins", stats.LoginsDeleted,
				"audits", stats.AuditsDeleted,
				"revocations", stats.RevocationsPurged,
				"attempts", stats.AttemptsPurged,
			)
		}
	}

	runOnce()

	ticker := time.NewTicker(cfg.Audit.CleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOnce()
		}
	}
}

// printBootstrapPassword 把自动生成的初始口令一次性打印到控制台。
//
// 刻意不使用结构化日志：口令不应进入日志文件的结构化字段。
// 同时明确提示运维"此口令已出现在控制台输出中，改密后应轮转日志"。
func printBootstrapPassword(username, password string) {
	const line = "================================================================"
	fmt.Fprintln(os.Stderr, line)
	fmt.Fprintln(os.Stderr, "已创建初始管理员账号（口令仅本次显示，请立即登录并修改）")
	fmt.Fprintf(os.Stderr, "  用户名: %s\n", username)
	fmt.Fprintf(os.Stderr, "  口  令: %s\n", password)
	fmt.Fprintln(os.Stderr, "安全提示: 该口令已出现在本次控制台输出中；修改口令后建议轮转或清理日志。")
	fmt.Fprintln(os.Stderr, line)
}

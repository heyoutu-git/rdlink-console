package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/heyoutu-git/rdlink-console/internal/model"
)

// auditService 是 AuditService 的默认实现。
type auditService struct{ base }

// auditService 实现 AuditService 接口（编译期断言）。
var _ AuditService = (*auditService)(nil)

// ErrEmptyBatch 表示请求中没有任何待处理项。
var ErrEmptyBatch = errors.New("service: 上报内容为空")

// ErrBatchTooLarge 表示单次上报条数超过上限。
var ErrBatchTooLarge = fmt.Errorf("service: 单次上报条数超过上限 %d", model.MaxBatchItems)

// ReportSessions 幂等写入会话留痕。
//
// 处理策略是**逐条独立**：一条校验失败不影响其余条目，
// 每条都在结果中给出状态，客户端据此只把成功/已存在的条目移出本地队列
// （FR-11-7 的"补传幂等"由此保证）。
//
// 只有在"整个请求不可处理"（空批量 / 超上限）时才返回 error，
// 让客户端能明确区分"请求被拒"与"部分条目有问题"。
func (s *auditService) ReportSessions(ctx context.Context, items []model.SessionReportItem, meta RequestMeta) (*model.BatchResponse, error) {
	if len(items) == 0 {
		return nil, ErrEmptyBatch
	}
	if len(items) > model.MaxBatchItems {
		return nil, ErrBatchTooLarge
	}

	nowMs := s.nowMs()
	resp := &model.BatchResponse{Results: make([]model.ItemResult, 0, len(items))}

	for idx, raw := range items {
		// 缺省用 HTTP 层带来的设备标识兜底（客户端未在负载中重复填写时）。
		if strings.TrimSpace(raw.DeviceID) == "" {
			raw.DeviceID = meta.DeviceID
		}

		rec, err := raw.Validate()
		if err != nil {
			resp.Results = append(resp.Results, model.ItemResult{
				Index:     idx,
				SessionID: raw.SessionID,
				Status:    model.StatusRejected,
				Error:     err.Error(),
			})
			resp.Summary.Rejected++
			continue
		}
		// 服务端兜底打码：即便客户端漏做，也不让明文 IP 落库（FR-11-4）。
		rec.LocalIPMasked = s.maskIP(rec.LocalIPMasked)
		rec.RemoteIPMasked = s.maskIP(rec.RemoteIPMasked)

		created, err := s.store().UpsertSession(ctx, rec, nowMs)
		if err != nil {
			// 存储层失败同样逐条汇报，不中断整批（避免一个异常条目卡住整个补传队列）。
			resp.Results = append(resp.Results, model.ItemResult{
				Index:     idx,
				SessionID: rec.SessionID,
				Status:    model.StatusRejected,
				Error:     "服务端写入失败，请稍后重试",
			})
			resp.Summary.Rejected++
			s.log.Error("写入会话记录失败", "session_id", rec.SessionID, "err", err)
			continue
		}

		direction := int(rec.Direction)
		status := model.StatusUpdated
		if created {
			status = model.StatusCreated
			resp.Summary.Created++
		} else {
			resp.Summary.Updated++
		}
		resp.Results = append(resp.Results, model.ItemResult{
			Index:     idx,
			SessionID: rec.SessionID,
			Direction: &direction,
			Status:    status,
		})

		// 设备画像：仅有 device_id 时才累积（鸿蒙端总会带）。
		if rec.ReporterDeviceID != "" {
			dev := &model.Device{
				DeviceID:    rec.ReporterDeviceID,
				Platform:    rec.ControllerPlatform,
				Hostname:    rec.ControlledHostname,
				LastAccount: rec.AccountID,
			}
			// 上报方为控制端时，本机就是控制端；为被控端时本机是被控端，
			// 此时平台信息来自被控端字段。
			if rec.Direction == model.DirectionInbound {
				dev.Platform = rec.ControlledPlatform
				dev.Hostname = rec.ControlledHostname
			}
			if err := s.store().UpsertDevice(ctx, dev, nowMs); err != nil {
				s.log.Warn("更新设备画像失败", "device_id", rec.ReporterDeviceID, "err", err)
			}
		}
	}
	return resp, nil
}

// ReportLogins 幂等写入登录留痕（客户端补充上报：本地登出、令牌过期等）。
//
// 服务端自身的登录/失败/登出已由 AccountService 直接落库，
// 本端点用于接收客户端侧的其他登录相关事件，二者共用 idem_key 去重。
func (s *auditService) ReportLogins(ctx context.Context, items []model.LoginReportItem, meta RequestMeta) (*model.BatchResponse, error) {
	if len(items) == 0 {
		return nil, ErrEmptyBatch
	}
	if len(items) > model.MaxBatchItems {
		return nil, ErrBatchTooLarge
	}

	nowMs := s.nowMs()
	resp := &model.BatchResponse{Results: make([]model.ItemResult, 0, len(items))}

	for idx, raw := range items {
		if strings.TrimSpace(raw.DeviceID) == "" {
			raw.DeviceID = meta.DeviceID
		}
		rec, err := raw.Validate()
		if err != nil {
			resp.Results = append(resp.Results, model.ItemResult{
				Index:  idx,
				Status: model.StatusRejected,
				Error:  err.Error(),
			})
			resp.Summary.Rejected++
			continue
		}
		// 来源 IP 以服务端观测为准，不采信客户端自报（更可信，且不引入伪造面）。
		rec.SourceIPMasked = s.maskIP(meta.SourceIP)

		created, err := s.store().InsertLogin(ctx, rec, nowMs)
		if err != nil {
			resp.Results = append(resp.Results, model.ItemResult{
				Index:  idx,
				Status: model.StatusRejected,
				Error:  "服务端写入失败，请稍后重试",
			})
			resp.Summary.Rejected++
			s.log.Error("写入登录记录失败", "err", err)
			continue
		}

		status := model.StatusUpdated
		if created {
			status = model.StatusCreated
			resp.Summary.Created++
		} else {
			// 幂等命中：视为服务端已接收，客户端可安全出队。
			resp.Summary.Updated++
		}
		resp.Results = append(resp.Results, model.ItemResult{
			Index:   idx,
			IdemKey: rec.IdemKey,
			Status:  status,
		})

		if rec.DeviceID != "" {
			dev := &model.Device{
				DeviceID:    rec.DeviceID,
				MyID:        rec.MyID,
				LastAccount: rec.AccountID,
			}
			if err := s.store().UpsertDevice(ctx, dev, nowMs); err != nil {
				s.log.Warn("更新设备画像失败", "device_id", rec.DeviceID, "err", err)
			}
		}
	}
	return resp, nil
}

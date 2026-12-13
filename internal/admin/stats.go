package admin

import (
	"context"
	"embed"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/server"
	"github.com/MinhVu309/veilnet-vpn/internal/store"
	"github.com/go-chi/chi/v5"
)

// DefaultSampleInterval là chu kỳ thu thập mẫu lưu lượng phục vụ biểu đồ thống kê (TR-08).
const DefaultSampleInterval = 10 * time.Second

//go:embed all:webui
var embeddedWebUI embed.FS

func defaultWebFS() fs.FS {
	sub, err := fs.Sub(embeddedWebUI, "webui")
	if err != nil {
		return embeddedWebUI
	}
	return sub
}

type activeSessionDTO struct {
	DeviceID        string `json:"deviceId"`
	UserID          string `json:"userId"`
	DeviceName      string `json:"deviceName"`
	Endpoint        string `json:"endpoint"`
	VirtualIP       string `json:"virtualIp"`
	ConnectedAt     string `json:"connectedAt"`
	LastHandshakeAt string `json:"lastHandshakeAt"`
	RxBytes         uint64 `json:"rxBytes"`
	TxBytes         uint64 `json:"txBytes"`
}

type sessionHistoryDTO struct {
	ID        int64   `json:"id"`
	DeviceID  string  `json:"deviceId"`
	Endpoint  string  `json:"endpoint"`
	VirtualIP string  `json:"virtualIp"`
	StartedAt string  `json:"startedAt"`
	EndedAt   *string `json:"endedAt"`
	RxBytes   uint64  `json:"rxBytes"`
	TxBytes   uint64  `json:"txBytes"`
	EndReason string  `json:"endReason"`
}

type trafficPointDTO struct {
	At      string `json:"at"`
	RxBytes uint64 `json:"rxBytes"`
	TxBytes uint64 `json:"txBytes"`
}

type auditDTO struct {
	ID         int64  `json:"id"`
	AdminID    string `json:"adminId"`
	Action     string `json:"action"`
	TargetType string `json:"targetType"`
	TargetID   string `json:"targetId"`
	At         string `json:"at"`
	DetailJSON string `json:"detailJson"`
}

// RunTrafficCollector thu thập bộ đếm RX/TX của các phiên trực tuyến theo chu kỳ 10s cho tới khi ctx bị hủy.
func (s *Server) RunTrafficCollector(ctx context.Context) {
	s.runTrafficCollectorWithInterval(ctx, DefaultSampleInterval)
}

func (s *Server) runTrafficCollectorWithInterval(ctx context.Context, interval time.Duration) {
	if s.core == nil {
		return
	}
	if interval <= 0 {
		interval = DefaultSampleInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.collectTrafficOnce(ctx)
		}
	}
}

func (s *Server) collectTrafficOnce(ctx context.Context) {
	if s.core == nil {
		return
	}
	sessions := s.core.ListSessions()
	if len(sessions) == 0 {
		return
	}
	now := s.now().UTC()
	for _, sess := range sessions {
		sample := store.TrafficSample{
			DeviceID: sess.DeviceID,
			At:       now,
			RxBytes:  sess.RxBytes,
			TxBytes:  sess.TxBytes,
		}
		if err := s.store.InsertTrafficSample(ctx, sample); err != nil {
			s.log.Warn("ghi mẫu lưu lượng thất bại", "device_id", sess.DeviceID, "err", err)
		}
	}
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	var rawSessions []server.SessionInfo
	if s.core != nil {
		rawSessions = s.core.ListSessions()
	}

	items := make([]activeSessionDTO, 0, len(rawSessions))
	for _, sess := range rawSessions {
		dto := activeSessionDTO{
			DeviceID:        sess.DeviceID,
			DeviceName:      sess.DeviceID,
			Endpoint:        sess.Endpoint,
			VirtualIP:       sess.VirtualIP.String(),
			ConnectedAt:     sess.ConnectedAt.UTC().Format(time.RFC3339),
			LastHandshakeAt: sess.LastHandshake.UTC().Format(time.RFC3339),
			RxBytes:         sess.RxBytes,
			TxBytes:         sess.TxBytes,
		}
		if dev, err := s.store.GetDevice(r.Context(), sess.DeviceID); err == nil {
			dto.UserID = dev.UserID
			if dev.Name != "" {
				dto.DeviceName = dev.Name
			}
		}
		items = append(items, dto)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleKickSession(w http.ResponseWriter, r *http.Request) {
	deviceID := strings.TrimSpace(chi.URLParam(r, "deviceId"))
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, "invalid_input", "deviceId không được để trống")
		return
	}
	if s.core == nil {
		writeError(w, http.StatusNotFound, "not_found", "không có phiên trực tuyến cho thiết bị")
		return
	}
	if err := s.core.Kick(deviceID, "kick"); err != nil {
		if errors.Is(err, server.ErrNoSession) {
			writeError(w, http.StatusNotFound, "not_found", "thiết bị hiện không có phiên trực tuyến")
			return
		}
		s.log.Error("kick phiên thất bại", "device_id", deviceID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "lỗi máy chủ nội bộ")
		return
	}
	s.recordAudit(r.Context(), "session.kick", "device", deviceID, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSessionHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	deviceID := strings.TrimSpace(q.Get("deviceId"))
	limit := parseIntQuery(q.Get("limit"), 50, 1, 200)
	offset := parseIntQuery(q.Get("offset"), 0, 0, 1_000_000)

	var fromTime, toTime time.Time
	if rawFrom := strings.TrimSpace(q.Get("from")); rawFrom != "" {
		parsed, err := time.Parse(time.RFC3339, rawFrom)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_input", "tham số from phải đúng định dạng RFC3339")
			return
		}
		fromTime = parsed.UTC()
	}
	if rawTo := strings.TrimSpace(q.Get("to")); rawTo != "" {
		parsed, err := time.Parse(time.RFC3339, rawTo)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_input", "tham số to phải đúng định dạng RFC3339")
			return
		}
		toTime = parsed.UTC()
	}
	if !fromTime.IsZero() && !toTime.IsZero() && fromTime.After(toTime) {
		writeError(w, http.StatusBadRequest, "invalid_input", "tham số from không được lớn hơn to")
		return
	}

	records, total, err := s.store.ListSessionHistory(r.Context(), deviceID, fromTime, toTime, limit, offset)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	items := make([]sessionHistoryDTO, 0, len(records))
	for _, rec := range records {
		var ended *string
		if rec.EndedAt != nil {
			v := rec.EndedAt.UTC().Format(time.RFC3339)
			ended = &v
		}
		vip := ""
		if rec.VirtualIP.IsValid() {
			vip = rec.VirtualIP.String()
		}
		items = append(items, sessionHistoryDTO{
			ID:        rec.ID,
			DeviceID:  rec.DeviceID,
			Endpoint:  rec.Endpoint,
			VirtualIP: vip,
			StartedAt: rec.StartedAt.UTC().Format(time.RFC3339),
			EndedAt:   ended,
			RxBytes:   rec.RxBytes,
			TxBytes:   rec.TxBytes,
			EndReason: rec.EndReason,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"items":  items,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

func (s *Server) handleStatsSummary(w http.ResponseWriter, r *http.Request) {
	totalUsers, enabledUsers, totalDevices, totalRx, totalTx, err := s.store.GetSummaryStats(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}

	var activeCount int
	if s.core != nil {
		active := s.core.ListSessions()
		activeCount = len(active)
		for _, sess := range active {
			totalRx += sess.RxBytes
			totalTx += sess.TxBytes
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"totalUsers":     totalUsers,
		"enabledUsers":   enabledUsers,
		"totalDevices":   totalDevices,
		"activeSessions": activeCount,
		"totalRxBytes":   totalRx,
		"totalTxBytes":   totalTx,
	})
}

func (s *Server) handleStatsTraffic(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	deviceID := strings.TrimSpace(q.Get("deviceId"))
	rangeParam := strings.TrimSpace(q.Get("range"))
	if rangeParam == "" {
		rangeParam = "24h"
	}

	var dur, bucket time.Duration
	switch rangeParam {
	case "1h":
		dur, bucket = time.Hour, 10*time.Second
	case "24h":
		dur, bucket = 24*time.Hour, 5*time.Minute
	case "7d":
		dur, bucket = 7*24*time.Hour, time.Hour
	default:
		writeError(w, http.StatusBadRequest, "invalid_input", "range chỉ chấp nhận 1h, 24h hoặc 7d")
		return
	}

	since := s.now().UTC().Add(-dur)
	samples, err := s.store.QueryTrafficSamples(r.Context(), deviceID, since, bucket)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	points := make([]trafficPointDTO, 0, len(samples))
	for _, sample := range samples {
		points = append(points, trafficPointDTO{
			At:      sample.At.UTC().Format(time.RFC3339),
			RxBytes: sample.RxBytes,
			TxBytes: sample.TxBytes,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"deviceId": deviceID,
		"range":    rangeParam,
		"points":   points,
	})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := parseIntQuery(q.Get("limit"), 100, 1, 200)
	offset := parseIntQuery(q.Get("offset"), 0, 0, 1_000_000)

	entries, total, err := s.store.ListAuditLogs(r.Context(), limit, offset)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	items := make([]auditDTO, 0, len(entries))
	for _, e := range entries {
		items = append(items, auditDTO{
			ID:         e.ID,
			AdminID:    e.AdminID,
			Action:     e.Action,
			TargetType: e.TargetType,
			TargetID:   e.TargetID,
			At:         e.At.UTC().Format(time.RFC3339),
			DetailJSON: e.DetailJSON,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"items":  items,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api" {
		writeError(w, http.StatusNotFound, "not_found", "đường dẫn API không tồn tại")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "invalid_input", "phương thức không được hỗ trợ")
		return
	}

	cleaned := path.Clean("/" + r.URL.Path)
	rel := strings.TrimPrefix(cleaned, "/")
	if rel == "" {
		rel = "index.html"
	}

	if s.serveWebFile(w, r, rel) {
		return
	}
	if !s.serveWebFile(w, r, "index.html") {
		writeError(w, http.StatusNotFound, "not_found", "không tìm thấy giao diện quản trị")
	}
}

func (s *Server) serveWebFile(w http.ResponseWriter, r *http.Request, name string) bool {
	if s.webFS == nil || !fs.ValidPath(name) {
		return false
	}
	info, err := fs.Stat(s.webFS, name)
	if err != nil || info.IsDir() {
		return false
	}
	f, err := s.webFS.Open(name)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	if rs, ok := f.(io.ReadSeeker); ok {
		http.ServeContent(w, r, info.Name(), info.ModTime(), rs)
		return true
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return false
	}
	http.ServeContent(w, r, info.Name(), info.ModTime(), strings.NewReader(string(data)))
	return true
}

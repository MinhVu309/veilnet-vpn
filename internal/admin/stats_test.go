package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/server"
	"github.com/MinhVu309/veilnet-vpn/internal/store"
)

func (f *fakeCore) setSessions(sessions []server.SessionInfo) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions = append([]server.SessionInfo(nil), sessions...)
}

func (f *fakeCore) kickedIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.kicked...)
}

func TestSessionsKickHistoryStatsAndAudit(t *testing.T) {
	env := newTestEnv(t)
	cookie := env.loginCookie(t)
	ctx := context.Background()

	// Tạo 2 user và 2 thiết bị để kiểm tra thống kê & ghép tên thiết bị.
	u1Rec := env.do(http.MethodPost, "/api/v1/users", map[string]any{
		"fullName": "Nguyễn Văn An",
		"email":    "an.stats@example.com",
		"enabled":  true,
	}, cookie)
	if u1Rec.Code != http.StatusCreated {
		t.Fatalf("create u1 = %d %s", u1Rec.Code, u1Rec.Body.String())
	}
	var u1 userDTO
	_ = json.Unmarshal(u1Rec.Body.Bytes(), &u1)

	u2Rec := env.do(http.MethodPost, "/api/v1/users", map[string]any{
		"fullName": "Lê Thị Bình",
		"email":    "binh.stats@example.com",
		"enabled":  false,
	}, cookie)
	if u2Rec.Code != http.StatusCreated {
		t.Fatalf("create u2 = %d %s", u2Rec.Code, u2Rec.Body.String())
	}

	d1Rec := env.do(http.MethodPost, "/api/v1/users/"+u1.ID+"/devices", map[string]any{
		"name":     "MacBook Pro",
		"staticIp": "10.8.0.20",
	}, cookie)
	if d1Rec.Code != http.StatusCreated {
		t.Fatalf("create d1 = %d %s", d1Rec.Code, d1Rec.Body.String())
	}
	var d1Wrap struct {
		Device deviceDTO `json:"device"`
	}
	_ = json.Unmarshal(d1Rec.Body.Bytes(), &d1Wrap)
	devID := d1Wrap.Device.ID

	// Ghi sẵn 1 phiên lịch sử đã kết thúc vào SQLite.
	sessID, err := env.store.RecordSessionStart(ctx, devID, "113.161.1.1:50000", netip.MustParseAddr("10.8.0.20"))
	if err != nil {
		t.Fatalf("RecordSessionStart: %v", err)
	}
	if err := env.store.RecordSessionEnd(ctx, sessID, 1000, 2000, "disconnect"); err != nil {
		t.Fatalf("RecordSessionEnd: %v", err)
	}

	// Thiết lập 1 phiên đang online trên Core.
	connAt := time.Date(2026, 12, 12, 11, 50, 0, 0, time.UTC)
	hsAt := time.Date(2026, 12, 12, 11, 59, 30, 0, time.UTC)
	env.core.setSessions([]server.SessionInfo{
		{
			DeviceID:      devID,
			VirtualIP:     netip.MustParseAddr("10.8.0.20"),
			Endpoint:      "113.161.1.1:51000",
			ConnectedAt:   connAt,
			LastHandshake: hsAt,
			RxBytes:       4096,
			TxBytes:       8192,
		},
	})

	// 1. GET /api/v1/sessions
	sessRec := env.do(http.MethodGet, "/api/v1/sessions", nil, cookie)
	if sessRec.Code != http.StatusOK {
		t.Fatalf("GET /sessions = %d %s", sessRec.Code, sessRec.Body.String())
	}
	var sessList struct {
		Items []activeSessionDTO `json:"items"`
	}
	if err := json.Unmarshal(sessRec.Body.Bytes(), &sessList); err != nil {
		t.Fatal(err)
	}
	if len(sessList.Items) != 1 || sessList.Items[0].DeviceName != "MacBook Pro" || sessList.Items[0].UserID != u1.ID {
		t.Fatalf("GET /sessions items = %+v", sessList.Items)
	}

	// 2. GET /api/v1/stats/summary (cộng cả lưu lượng phiên đã đóng lẫn phiên online)
	sumRec := env.do(http.MethodGet, "/api/v1/stats/summary", nil, cookie)
	if sumRec.Code != http.StatusOK {
		t.Fatalf("GET /stats/summary = %d %s", sumRec.Code, sumRec.Body.String())
	}
	var summary struct {
		TotalUsers     int    `json:"totalUsers"`
		EnabledUsers   int    `json:"enabledUsers"`
		TotalDevices   int    `json:"totalDevices"`
		ActiveSessions int    `json:"activeSessions"`
		TotalRxBytes   uint64 `json:"totalRxBytes"`
		TotalTxBytes   uint64 `json:"totalTxBytes"`
	}
	if err := json.Unmarshal(sumRec.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.TotalUsers != 2 || summary.EnabledUsers != 1 || summary.TotalDevices != 1 ||
		summary.ActiveSessions != 1 || summary.TotalRxBytes != 5096 || summary.TotalTxBytes != 10192 {
		t.Fatalf("summary = %+v", summary)
	}

	// 3. Bộ thu thập lưu lượng định kỳ 10s + GET /api/v1/stats/traffic
	collectorCtx, cancelCollector := context.WithCancel(context.Background())
	doneCollector := make(chan struct{})
	go func() {
		env.srv.runTrafficCollectorWithInterval(collectorCtx, 15*time.Millisecond)
		close(doneCollector)
	}()
	time.Sleep(45 * time.Millisecond)
	cancelCollector()
	<-doneCollector

	trafRec := env.do(http.MethodGet, "/api/v1/stats/traffic?deviceId="+devID+"&range=1h", nil, cookie)
	if trafRec.Code != http.StatusOK {
		t.Fatalf("GET /stats/traffic = %d %s", trafRec.Code, trafRec.Body.String())
	}
	var traffic struct {
		DeviceID string            `json:"deviceId"`
		Range    string            `json:"range"`
		Points   []trafficPointDTO `json:"points"`
	}
	if err := json.Unmarshal(trafRec.Body.Bytes(), &traffic); err != nil {
		t.Fatal(err)
	}
	for _, rng := range []string{"24h", "7d"} {
		if r := env.do(http.MethodGet, "/api/v1/stats/traffic?range="+rng, nil, cookie); r.Code != http.StatusOK {
			t.Fatalf("range=%s: %d", rng, r.Code)
		}
	}
	if traffic.DeviceID != devID || traffic.Range != "1h" || len(traffic.Points) == 0 {
		t.Fatalf("traffic = %+v", traffic)
	}

	// Range sai trả 400.
	if badRange := env.do(http.MethodGet, "/api/v1/stats/traffic?range=30d", nil, cookie); badRange.Code != http.StatusBadRequest {
		t.Fatalf("invalid range status = %d, want 400", badRange.Code)
	}

	// 4. POST /api/v1/sessions/{deviceId}/kick (thành công + 404 khi không có phiên)
	kickRec := env.do(http.MethodPost, "/api/v1/sessions/"+devID+"/kick", nil, cookie)
	if kickRec.Code != http.StatusNoContent {
		t.Fatalf("POST /sessions/kick = %d %s", kickRec.Code, kickRec.Body.String())
	}
	if got := env.core.kickedIDs(); len(got) != 1 || got[0] != devID {
		t.Fatalf("kicked = %v, want [%s]", got, devID)
	}

	kickMissing := env.do(http.MethodPost, "/api/v1/sessions/dev_khong_online/kick", nil, cookie)
	if kickMissing.Code != http.StatusNotFound {
		t.Fatalf("kick missing session = %d, want 404", kickMissing.Code)
	}

	// 5. GET /api/v1/sessions/history
	histRec := env.do(http.MethodGet, "/api/v1/sessions/history?deviceId="+devID+"&limit=10&offset=0", nil, cookie)
	if histRec.Code != http.StatusOK {
		t.Fatalf("GET /sessions/history = %d %s", histRec.Code, histRec.Body.String())
	}
	var hist struct {
		Items []sessionHistoryDTO `json:"items"`
		Total int                 `json:"total"`
	}
	if err := json.Unmarshal(histRec.Body.Bytes(), &hist); err != nil {
		t.Fatal(err)
	}
	if hist.Total != 1 || len(hist.Items) != 1 || hist.Items[0].EndReason != "disconnect" {
		t.Fatalf("history = %+v", hist)
	}

	if badFrom := env.do(http.MethodGet, "/api/v1/sessions/history?from=not-a-time", nil, cookie); badFrom.Code != http.StatusBadRequest {
		t.Fatalf("bad from status = %d, want 400", badFrom.Code)
	}

	// 6. GET /api/v1/audit (phải có session.kick mới nhất)
	auditRec := env.do(http.MethodGet, "/api/v1/audit?limit=10&offset=0", nil, cookie)
	if auditRec.Code != http.StatusOK {
		t.Fatalf("GET /audit = %d %s", auditRec.Code, auditRec.Body.String())
	}
	var auditResp struct {
		Items []auditDTO `json:"items"`
		Total int        `json:"total"`
	}
	if err := json.Unmarshal(auditRec.Body.Bytes(), &auditResp); err != nil {
		t.Fatal(err)
	}
	if auditResp.Total < 4 || len(auditResp.Items) == 0 || auditResp.Items[0].Action != "session.kick" {
		t.Fatalf("audit = %+v", auditResp)
	}
}

func TestEmbeddedSPAFallback(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	memWeb := fstest.MapFS{
		"index.html":    {Data: []byte("<html><body>SPA_INDEX</body></html>")},
		"assets/app.js": {Data: []byte("console.log('ok');")},
	}

	srv, err := New(Options{
		Store:     st,
		JWTSecret: "0123456789abcdef0123456789abcdef",
		WebFS:     memWeb,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Route SPA trả về index.html
	for _, p := range []string{"/", "/sessions", "/statistics/24h"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SPA_INDEX") {
			t.Fatalf("GET %s = %d %q", p, rec.Code, rec.Body.String())
		}
	}

	// File tĩnh trả đúng nội dung
	assetReq := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	assetRec := httptest.NewRecorder()
	srv.ServeHTTP(assetRec, assetReq)
	if assetRec.Code != http.StatusOK || !strings.Contains(assetRec.Body.String(), "console.log") {
		t.Fatalf("GET /assets/app.js = %d %q", assetRec.Code, assetRec.Body.String())
	}

	// Route /api/* không tồn tại phải trả 404 JSON chứ không trả index.html
	api404Req := httptest.NewRequest(http.MethodGet, "/api/v1/unknown-endpoint", nil)
	api404Rec := httptest.NewRecorder()
	srv.ServeHTTP(api404Rec, api404Req)
	if api404Rec.Code != http.StatusNotFound || !strings.Contains(api404Rec.Body.String(), `"not_found"`) {
		t.Fatalf("GET /api/v1/unknown-endpoint = %d %q", api404Rec.Code, api404Rec.Body.String())
	}
}

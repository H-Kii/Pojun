package vulnintel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// 模拟「代理先返回响应头、但传大响应体时卡住」：首跳在 Client.Timeout
// 内拿不到完整响应，fetch 必须用同一查询改直连重试，而不是让整轮同步失败。
type stallRoundTripper struct {
	calls atomic.Int32
}

func (s *stallRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	s.calls.Add(1)
	<-req.Context().Done()
	return nil, req.Context().Err()
}

func TestNVDFetchRetriesDirectAfterPrimaryTimeout(t *testing.T) {
	// 直连回源：返回一条合法 NVD 记录。
	var directHits atomic.Int32
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"totalResults":1,"resultsPerPage":2000,"startIndex":0,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","descriptions":[{"lang":"en","value":"test"}]}}]}`))
	}))
	defer direct.Close()

	primary := &stallRoundTripper{}
	c := &NvdClient{
		Base:   direct.URL,
		APIKey: "test-key-nvd-fallback", // 非空 key 让共享限速间隔固定为 700ms，测试不拖 6.5s
		HTTP:   &http.Client{Timeout: 40 * time.Millisecond, Transport: primary},
		Direct: &http.Client{Timeout: 2 * time.Second},
	}

	got, err := c.FetchByCVEID(context.Background(), "CVE-2026-0001")
	if err != nil {
		t.Fatalf("fetch 应在代理超时后改直连成功: %v", err)
	}
	if primary.calls.Load() != 1 {
		t.Fatalf("主路径调用=%d，应只尝试 1 次", primary.calls.Load())
	}
	if directHits.Load() != 1 {
		t.Fatalf("直连回退调用=%d，应重试 1 次", directHits.Load())
	}
	if len(got.Vulnerabilities) != 1 || got.Vulnerabilities[0].CVE.ID != "CVE-2026-0001" {
		t.Fatalf("直连回退结果不对: %+v", got)
	}
}

// HTTP 4xx 是源侧答案，不能改直连重试（多耗配额且答案不变）。
func TestNVDFetchDoesNotRetryDirectOnHTTPError(t *testing.T) {
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer primary.Close()
	var directHits atomic.Int32
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		_, _ = w.Write([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
	}))
	defer direct.Close()

	c := &NvdClient{
		Base:   primary.URL,
		APIKey: "test-key-nvd-no-404",
		HTTP:   primary.Client(),
		Direct: &http.Client{Timeout: 2 * time.Second},
	}
	if _, err := c.FetchByCVEID(context.Background(), "CVE-2026-0002"); err == nil {
		t.Fatal("404 应返回错误")
	}
	if directHits.Load() != 0 {
		t.Fatalf("404 不应直连重试，实际直连 %d 次", directHits.Load())
	}
}

func TestIsRetryableNVDFetchError(t *testing.T) {
	retry := []string{
		`Get "https://services.nvd.nist.gov/rest/json/cves/2.0": net/http: request canceled (Client.Timeout exceeded while awaiting headers)`,
		`nvd api decode: context deadline exceeded`,
		`Get "https://services.nvd.nist.gov/...": unexpected EOF`,
		`nvd api status 503: service unavailable`,
		`Get "https://services.nvd.nist.gov/...": i/o timeout`,
	}
	for _, msg := range retry {
		if !isRetryableNVDFetchError(errString(msg)) {
			t.Errorf("应可重试: %s", msg)
		}
	}
	noRetry := []string{
		`nvd api status 403: forbidden`,
		`nvd api status 404: not found`,
		`nvd api status 429: too many requests`,
		`invalid character 'x' looking for beginning of value`,
	}
	for _, msg := range noRetry {
		if isRetryableNVDFetchError(errString(msg)) {
			t.Errorf("不应重试: %s", msg)
		}
	}
	if isRetryableNVDFetchError(nil) {
		t.Error("nil 不应重试")
	}
}

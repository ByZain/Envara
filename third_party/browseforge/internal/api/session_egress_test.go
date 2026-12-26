package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"browseforge/internal/browser"
	"github.com/playwright-community/playwright-go"
)

type egressAPIPage struct {
	playwright.Page
	closes   int
	evaluate func(string) (any, error)
	onClose  func()
}

func (p *egressAPIPage) Close(...playwright.PageCloseOptions) error {
	p.closes++
	if p.onClose != nil {
		p.onClose()
	}
	return nil
}
func (p *egressAPIPage) IsClosed() bool { return p.closes > 0 }
func (p *egressAPIPage) Evaluate(expression string, _ ...any) (any, error) {
	return p.evaluate(expression)
}

type egressAPIContext struct {
	playwright.BrowserContext
	page    *egressAPIPage
	calls   int
	newPage func() (playwright.Page, error)
}

func (c *egressAPIContext) NewPage() (playwright.Page, error) {
	c.calls++
	if c.newPage != nil {
		return c.newPage()
	}
	return c.page, nil
}

func egressAPIFixture(digest string, evaluate func(string) (any, error)) (*handler, *browser.Session, *egressAPIContext) {
	page := &egressAPIPage{evaluate: evaluate}
	ctx := &egressAPIContext{page: page}
	s := &browser.Session{ID: "sess_fixture", InstanceID: strings.Repeat("a", 32), ProfileID: "fixture", Context: ctx}
	setGuardedLinkField(s, "routeDigest", digest)
	mgr := &browser.Manager{}
	setGuardedLinkField(mgr, "sessions", map[string]*browser.Session{s.ID: s})
	return &handler{mgr: mgr}, s, ctx
}

func egressRequestBody(instanceID, digest string) string {
	body, _ := json.Marshal(map[string]string{"instance_id": instanceID, "route_digest": digest})
	return string(body)
}

func TestSessionLinkEgressReturnsSanitizedObservationAndClosesTemporaryPage(t *testing.T) {
	const digest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	h, s, ctx := egressAPIFixture(digest, func(string) (any, error) {
		return map[string]any{"ip": "8.8.8.8", "country_code": "us"}, nil
	})
	rec := httptest.NewRecorder()
	h.sessionLinkEgress(rec, linkRequest(egressRequestBody(s.InstanceID, digest)))
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("egress observation refused: status=%d", rec.Code)
	}
	var response struct {
		Data struct {
			IP          string `json:"ip"`
			CountryCode string `json:"country_code"`
			Proxied     bool   `json:"proxied"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("invalid response: %v", err)
	}
	if response.Data.IP != "8.8.8.8" || response.Data.CountryCode != "US" || !response.Data.Proxied {
		t.Fatalf("unexpected sanitized observation: %+v", response.Data)
	}
	if strings.Contains(rec.Body.String(), digest) || strings.Contains(rec.Body.String(), "proxy") {
		t.Fatal("egress response leaked route details")
	}
	if ctx.calls != 1 || ctx.page.closes != 1 {
		t.Fatalf("temporary page lifecycle mismatch: created=%d closes=%d", ctx.calls, ctx.page.closes)
	}
}

func TestSessionLinkEgressReportsDirectLaunchWithoutProxy(t *testing.T) {
	digest := browser.SessionRouteDigest(nil)
	h, s, ctx := egressAPIFixture(digest, func(string) (any, error) {
		return map[string]any{"ip": "8.8.8.8", "country_code": "PH"}, nil
	})
	rec := httptest.NewRecorder()
	h.sessionLinkEgress(rec, linkRequest(egressRequestBody(s.InstanceID, digest)))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"proxied":false`) {
		t.Fatalf("direct launch proxied flag mismatch: %d %s", rec.Code, rec.Body.String())
	}
	if ctx.page.closes != 1 {
		t.Fatal("direct launch probe did not close the temporary page")
	}
}

func TestSessionLinkEgressRejectsInvalidBodiesAndStaleBindingBeforeCreatingPage(t *testing.T) {
	const digest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	instance := strings.Repeat("a", 32)
	for _, test := range []struct {
		name string
		body string
		code int
	}{
		{"caller supplied url", `{"instance_id":"` + instance + `","route_digest":"` + digest + `","url":"https://example.test/"}`, 400},
		{"two json objects", `{"instance_id":"` + instance + `","route_digest":"` + digest + `"} {}`, 400},
		{"empty fields", `{"instance_id":"","route_digest":""}`, 400},
		{"stale instance", egressRequestBody("old", digest), 409},
		{"stale digest", egressRequestBody(instance, "wrong"), 409},
	} {
		t.Run(test.name, func(t *testing.T) {
			h, _, ctx := egressAPIFixture(digest, func(string) (any, error) { return nil, errors.New("unexpected evaluate") })
			rec := httptest.NewRecorder()
			h.sessionLinkEgress(rec, linkRequest(test.body))
			if rec.Code != test.code || ctx.calls != 0 {
				t.Fatalf("invalid request reached browser: status=%d calls=%d", rec.Code, ctx.calls)
			}
		})
	}
}

func TestSessionLinkEgressReportsProbeFailureAndClosingManager(t *testing.T) {
	const digest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	for _, test := range []struct {
		name     string
		evaluate func(string) (any, error)
	}{
		{"evaluation failure", func(string) (any, error) { return nil, errors.New("net::ERR_PROXY_CONNECTION_FAILED") }},
		{"missing observation", func(string) (any, error) { return nil, nil }},
		{"invalid ip", func(string) (any, error) { return map[string]any{"ip": "10.0.0.1", "country_code": "PH"}, nil }},
	} {
		t.Run(test.name, func(t *testing.T) {
			h, s, ctx := egressAPIFixture(digest, test.evaluate)
			rec := httptest.NewRecorder()
			h.sessionLinkEgress(rec, linkRequest(egressRequestBody(s.InstanceID, digest)))
			if rec.Code != 502 || !strings.Contains(rec.Body.String(), "LINK_BROWSER_EGRESS_UNVERIFIED") {
				t.Fatalf("probe failure not reported: %d %s", rec.Code, rec.Body.String())
			}
			if ctx.page.closes != 1 {
				t.Fatal("failed probe did not close the temporary page")
			}
		})
	}
	t.Run("manager closing", func(t *testing.T) {
		h, s, ctx := egressAPIFixture(digest, func(string) (any, error) { return nil, errors.New("unexpected evaluate") })
		setGuardedLinkField(h.mgr, "closing", true)
		rec := httptest.NewRecorder()
		h.sessionLinkEgress(rec, linkRequest(egressRequestBody(s.InstanceID, digest)))
		if rec.Code != 409 || !strings.Contains(rec.Body.String(), "LINK_BROWSER_CHANGED") || ctx.calls != 0 {
			t.Fatalf("closing manager accepted request: %d", rec.Code)
		}
	})
}

func TestSessionLinkEgressClosesTemporaryPageOnRequestTimeout(t *testing.T) {
	const digest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	released := make(chan struct{})
	page := &egressAPIPage{
		evaluate: func(string) (any, error) { <-released; return nil, errors.New("cancelled") },
		onClose:  func() { close(released) },
	}
	h, s, ctx := egressAPIFixture(digest, nil)
	ctx.page = page
	request := linkRequest(egressRequestBody(s.InstanceID, digest))
	ctxTimeout, cancel := context.WithTimeout(request.Context(), 30*time.Millisecond)
	defer cancel()
	rec := httptest.NewRecorder()
	h.sessionLinkEgress(rec, request.WithContext(ctxTimeout))
	if rec.Code != 504 || !strings.Contains(rec.Body.String(), "LINK_BROWSER_EGRESS_UNVERIFIED") {
		t.Fatalf("timeout not reported: %d %s", rec.Code, rec.Body.String())
	}
	if page.closes != 1 {
		t.Fatal("timed-out probe did not close the temporary page")
	}
}

func TestSessionLinkEgressRouteRequiresAuthenticationAndRejectsUnknownSession(t *testing.T) {
	t.Setenv("BROWSEFORGE_TOKEN", "egress-fixture-api-token")
	h := newDesktopHandler(t)
	h.cfg.DataDir = t.TempDir()
	router, err := NewRouter(h.cfg, h.store, h.mgr, nil)
	if err != nil {
		t.Fatal(err)
	}
	body := egressRequestBody(strings.Repeat("a", 32), strings.Repeat("b", 64))
	request := func(authorized bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/sessions/sess_fixture/link-egress", strings.NewReader(body))
		if authorized {
			r.Header.Set("Authorization", "Bearer egress-fixture-api-token")
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, r)
		return rec
	}
	if rec := request(false); rec.Code != 401 {
		t.Fatalf("unauthenticated egress request admitted: %d %s", rec.Code, rec.Body.String())
	}
	if rec := request(true); rec.Code != 409 || !strings.Contains(rec.Body.String(), "LINK_BROWSER_CHANGED") {
		t.Fatalf("authorized unknown session was not rejected: %d %s", rec.Code, rec.Body.String())
	}
}

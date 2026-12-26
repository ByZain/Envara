package browser

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"browseforge/internal/profile"
	"github.com/playwright-community/playwright-go"
)

type egressTestPage struct {
	playwright.Page
	closes   atomic.Int32
	closed   chan struct{}
	closeOne sync.Once
	closeErr error
	evaluate func(string) (any, error)
}

func newEgressTestPage(evaluate func(string) (any, error)) *egressTestPage {
	return &egressTestPage{closed: make(chan struct{}), evaluate: evaluate}
}

func (p *egressTestPage) Close(...playwright.PageCloseOptions) error {
	p.closes.Add(1)
	if p.closeErr != nil {
		return p.closeErr
	}
	p.closeOne.Do(func() { close(p.closed) })
	return nil
}

func (p *egressTestPage) IsClosed() bool {
	select {
	case <-p.closed:
		return true
	default:
		return false
	}
}

func (p *egressTestPage) Evaluate(expression string, _ ...any) (any, error) {
	return p.evaluate(expression)
}

type egressTestContext struct {
	*desktopTestContext
	newPage func() (playwright.Page, error)
	calls   int
}

func (c *egressTestContext) NewPage() (playwright.Page, error) {
	c.calls++
	if c.newPage != nil {
		return c.newPage()
	}
	return nil, errors.New("missing page source")
}

func egressFixture(page *egressTestPage, digest string) (*Manager, *Session, *egressTestContext) {
	m, s, desktop := testDesktopSession()
	s.InstanceID, s.routeDigest = "instance", digest
	ctx := &egressTestContext{desktopTestContext: desktop}
	ctx.newPage = func() (playwright.Page, error) { return page, nil }
	s.Context = ctx
	return m, s, ctx
}

func TestSessionEgressMeasuresInOwnedPageAndReportsProxyConfiguration(t *testing.T) {
	proxy := &profile.ProxyConfig{Type: "http", Host: "127.0.0.1", Port: 18452, Username: "fixture-user", Password: "fixture-password"}
	for _, test := range []struct {
		name    string
		digest  string
		proxied bool
	}{
		{"proxied launch", SessionRouteDigest(proxy), true},
		{"direct launch", SessionRouteDigest(nil), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			page := newEgressTestPage(func(expression string) (any, error) {
				if expression != sessionEgressScript {
					t.Fatal("egress probe ran an unexpected script")
				}
				return map[string]any{"ip": "8.8.8.8", "country_code": "ph"}, nil
			})
			m, s, ctx := egressFixture(page, test.digest)
			defer m.Close()
			selected := &desktopTestPage{}
			s.Page = selected
			result, err := m.ProbeSessionEgress(context.Background(), s.ID, s.InstanceID, s.routeDigest)
			if err != nil {
				t.Fatalf("probe failed: %v", err)
			}
			if result.IP != "8.8.8.8" || result.CountryCode != "PH" || result.Proxied != test.proxied {
				t.Fatalf("unexpected sanitized result: %+v", result)
			}
			if ctx.calls != 1 || page.closes.Load() != 1 {
				t.Fatalf("expected one temporary page created and closed: created=%d closes=%d", ctx.calls, page.closes.Load())
			}
			if s.Page != selected || selected.focuses != 0 {
				t.Fatal("egress probe replaced or focused the selected page")
			}
		})
	}
}

func TestSessionEgressRejectsChangedBindingBeforeCreatingAnyPage(t *testing.T) {
	page := newEgressTestPage(func(string) (any, error) { return nil, errors.New("unexpected evaluate") })
	m, s, ctx := egressFixture(page, SessionRouteDigest(&profile.ProxyConfig{Type: "http", Host: "127.0.0.1", Port: 18452}))
	defer m.Close()
	for _, expected := range [][2]string{{"other", s.routeDigest}, {s.InstanceID, "other"}, {"", ""}} {
		if _, err := m.ProbeSessionEgress(context.Background(), s.ID, expected[0], expected[1]); !errors.Is(err, ErrSessionLinkChanged) {
			t.Fatalf("changed binding accepted: %v", err)
		}
	}
	if ctx.calls != 0 || page.closes.Load() != 0 {
		t.Fatal("refused binding created a temporary page")
	}
	m.closing = true
	if _, err := m.ProbeSessionEgress(context.Background(), s.ID, s.InstanceID, s.routeDigest); !errors.Is(err, ErrManagerClosing) {
		t.Fatalf("closing manager accepted: %v", err)
	}
	m.closing = false
}

func TestSessionEgressAlwaysClosesTemporaryPageOnFailure(t *testing.T) {
	proxy := &profile.ProxyConfig{Type: "http", Host: "127.0.0.1", Port: 18452}
	cases := []struct {
		name     string
		evaluate func(string) (any, error)
	}{
		{"evaluation error", func(string) (any, error) { return nil, errors.New("net::ERR_PROXY_CONNECTION_FAILED") }},
		{"null observation", func(string) (any, error) { return nil, nil }},
		{"wrong shape", func(string) (any, error) { return "8.8.8.8", nil }},
		{"private ip", func(string) (any, error) { return map[string]any{"ip": "10.0.0.1", "country_code": "PH"}, nil }},
		{"special ip", func(string) (any, error) { return map[string]any{"ip": "203.0.113.9", "country_code": "PH"}, nil }},
		{"documentation ipv6", func(string) (any, error) { return map[string]any{"ip": "2001:db8::1", "country_code": "PH"}, nil }},
		{"bad country", func(string) (any, error) { return map[string]any{"ip": "8.8.8.8", "country_code": "PHL"}, nil }},
		{"wrong country type", func(string) (any, error) { return map[string]any{"ip": "8.8.8.8", "country_code": 1}, nil }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			page := newEgressTestPage(test.evaluate)
			m, s, _ := egressFixture(page, SessionRouteDigest(proxy))
			defer m.Close()
			if _, err := m.ProbeSessionEgress(context.Background(), s.ID, s.InstanceID, s.routeDigest); !errors.Is(err, ErrSessionEgressUnverified) {
				t.Fatalf("unverified egress accepted: %v", err)
			}
			if page.closes.Load() != 1 {
				t.Fatalf("temporary page was not closed: %d", page.closes.Load())
			}
		})
	}
}

func TestSessionEgressClosesTemporaryPageOnTimeout(t *testing.T) {
	proxy := &profile.ProxyConfig{Type: "http", Host: "127.0.0.1", Port: 18452}
	entered := make(chan struct{})
	var page *egressTestPage
	page = newEgressTestPage(func(string) (any, error) {
		close(entered)
		<-page.closed
		return nil, errors.New("page closed")
	})
	m, s, _ := egressFixture(page, SessionRouteDigest(proxy))
	defer m.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err := m.ProbeSessionEgress(ctx, s.ID, s.InstanceID, s.routeDigest)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout not reported: %v", err)
	}
	if page.closes.Load() != 1 {
		t.Fatalf("temporary page was not closed after timeout: %d", page.closes.Load())
	}
}

func TestSessionEgressClosesTemporaryPageWhenLaunchIsReplaced(t *testing.T) {
	proxy := &profile.ProxyConfig{Type: "http", Host: "127.0.0.1", Port: 18452}
	page := newEgressTestPage(func(string) (any, error) { return map[string]any{"ip": "8.8.8.8", "country_code": "PH"}, nil })
	m, s, ctx := egressFixture(page, SessionRouteDigest(proxy))
	defer m.Close()
	replacement := &Session{ID: s.ID, ProfileID: s.ProfileID, InstanceID: "new-launch", routeDigest: "new-route"}
	ctx.newPage = func() (playwright.Page, error) {
		m.mu.Lock()
		m.sessions[s.ID] = replacement
		m.mu.Unlock()
		return page, nil
	}
	if _, err := m.ProbeSessionEgress(context.Background(), s.ID, s.InstanceID, s.routeDigest); !errors.Is(err, ErrSessionLinkChanged) {
		t.Fatalf("replaced launch accepted: %v", err)
	}
	if page.closes.Load() != 1 || replacement.Page != nil {
		t.Fatal("temporary page for a replaced launch was not cleaned up")
	}
}

func TestSessionEgressScriptUsesFixedAllowlistWithLimits(t *testing.T) {
	urls := regexp.MustCompile(`https://[^'"]+`).FindAllString(sessionEgressScript, -1)
	if len(urls) != 2 || urls[0] != "https://ipwho.is/" || urls[1] != "https://ipapi.co/json/" {
		t.Fatalf("unexpected probe allowlist: %v", urls)
	}
	for _, required := range []string{
		"credentials: 'omit'", "redirect: 'error'", "cache: 'no-store'", "AbortController()",
		"setTimeout(() => controller.abort(), 4500)", "maxBytes = 16384", "reader.cancel()",
		"endpoint.format === 'ipapi'", "return { ip, country_code: country }",
	} {
		if !strings.Contains(sessionEgressScript, required) {
			t.Fatalf("egress script missing %q", required)
		}
	}
}

func TestSessionEgressPageCreationFailureIsReported(t *testing.T) {
	m, s, ctx := egressFixture(newEgressTestPage(nil), SessionRouteDigest(&profile.ProxyConfig{Type: "http", Host: "127.0.0.1", Port: 18452}))
	defer m.Close()
	ctx.newPage = func() (playwright.Page, error) { return nil, errors.New("context closed") }
	if _, err := m.ProbeSessionEgress(context.Background(), s.ID, s.InstanceID, s.routeDigest); err == nil {
		t.Fatal("page creation failure accepted")
	}
}

func TestSessionEgressFailsClosedWhenTemporaryPageCannotBeClosed(t *testing.T) {
	proxy := &profile.ProxyConfig{Type: "http", Host: "127.0.0.1", Port: 18452}
	page := newEgressTestPage(func(string) (any, error) { return map[string]any{"ip": "8.8.8.8", "country_code": "PH"}, nil })
	page.closeErr = errors.New("close failed")
	m, s, _ := egressFixture(page, SessionRouteDigest(proxy))
	defer m.Close()
	if _, err := m.ProbeSessionEgress(context.Background(), s.ID, s.InstanceID, s.routeDigest); !errors.Is(err, ErrSessionEgressUnverified) {
		t.Fatalf("unclosed temporary page accepted: %v", err)
	}
	if page.closes.Load() != 1 {
		t.Fatalf("close was not attempted: %d", page.closes.Load())
	}
}

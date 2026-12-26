package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
)

var ErrSessionEgressUnverified = errors.New("browser egress could not be verified")

// SessionEgress is the sanitized result of one browser-side measurement.
// It deliberately carries no proxy endpoint, credentials or route digest.
type SessionEgress struct {
	IP          string `json:"ip"`
	CountryCode string `json:"country_code"`
	Proxied     bool   `json:"proxied"`
}

// The allowlist mirrors the desktop's GEO_ENDPOINTS contract. It is fixed in
// the backend; callers can never supply a probe URL.
var sessionEgressEndpoints = []map[string]string{
	{"url": "https://ipwho.is/", "format": "ipwho"},
	{"url": "https://ipapi.co/json/", "format": "ipapi"},
}

const (
	sessionEgressAttemptTimeoutMS = 4500
	sessionEgressMaxBodyBytes     = 16384
)

// sessionEgressScriptTemplate runs inside one owned temporary page in the
// captured BrowserContext, so the request uses that exact browser instance's
// route. Each provider is time-limited, the response body is streamed with a
// hard byte limit, and only the public IP and country code are returned.
const sessionEgressScriptTemplate = `(async () => {
  const endpoints = %s;
  const maxBytes = %d;
  for (const endpoint of endpoints) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), %d);
    try {
      const response = await fetch(endpoint.url, {
        credentials: 'omit', redirect: 'error', cache: 'no-store',
        referrerPolicy: 'no-referrer', signal: controller.signal,
      });
      if (!response.ok || !response.body) continue;
      const reader = response.body.getReader();
      const chunks = [];
      let size = 0;
      let tooLarge = false;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > maxBytes) { tooLarge = true; await reader.cancel(); break; }
        chunks.push(value);
      }
      if (tooLarge) continue;
      const bytes = new Uint8Array(size);
      let offset = 0;
      for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
      const data = JSON.parse(new TextDecoder().decode(bytes));
      if (!data || typeof data !== 'object' || Array.isArray(data) || data.success === false || data.error) continue;
      const ip = data.ip;
      const rawCountry = endpoint.format === 'ipapi' ? (data.country_code ?? data.country) : data.country_code;
      const country = typeof rawCountry === 'string' ? rawCountry.trim().toUpperCase() : '';
      if (typeof ip !== 'string' || ip.length < 2 || ip.length > 45 || !/^[A-Z]{2}$/.test(country)) continue;
      return { ip, country_code: country };
    } catch { /* try the next fixed endpoint in the same owned page */ }
    finally { clearTimeout(timer); }
  }
  return null;
})()`

var sessionEgressScript = buildSessionEgressScript()

func buildSessionEgressScript() string {
	endpoints, err := json.Marshal(sessionEgressEndpoints)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf(sessionEgressScriptTemplate, endpoints, sessionEgressMaxBodyBytes, sessionEgressAttemptTimeoutMS)
}

var sessionEgressIPv4Exclusions = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var sessionEgressIPv6Exclusions = []netip.Prefix{
	netip.MustParsePrefix("2001:db8::/32"),
}

var directSessionRouteDigest = SessionRouteDigest(nil)

// sessionLinkBinding applies the same launch/route binding rules as
// NewSessionLinkPage under one registry read.
func (m *Manager) sessionLinkBinding(id, instanceID, routeDigest string) (*Session, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closing {
		return nil, false, ErrManagerClosing
	}
	s := m.sessions[id]
	valid := s != nil && !s.closed.Load() && s.Context != nil && instanceID != "" && routeDigest != "" && s.InstanceID == instanceID && s.routeDigest == routeDigest
	if !valid {
		return nil, false, ErrSessionLinkChanged
	}
	return s, s.routeDigest != directSessionRouteDigest, nil
}

func (m *Manager) sessionLinkStillBound(id string, s *Session) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return !m.closing && m.sessions[id] == s && !s.closed.Load()
}

// ProbeSessionEgress opens one temporary page in the exact captured
// BrowserContext, measures the browser's own public egress and always closes
// that page. The temporary page never replaces Session.Page or takes focus.
func (m *Manager) ProbeSessionEgress(ctx context.Context, id, instanceID, routeDigest string) (SessionEgress, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return SessionEgress{}, err
	}
	s, proxied, err := m.sessionLinkBinding(id, instanceID, routeDigest)
	if err != nil {
		return SessionEgress{}, err
	}
	page, err := s.Context.NewPage()
	if err != nil {
		return SessionEgress{}, err
	}
	var closeOnce sync.Once
	var closeErr error
	closePage := func() {
		closeOnce.Do(func() { closeErr = page.Close() })
	}
	defer closePage()
	if !m.sessionLinkStillBound(id, s) {
		return SessionEgress{}, ErrSessionLinkChanged
	}
	type evaluation struct {
		value any
		err   error
	}
	evaluated := make(chan evaluation, 1)
	go func() {
		value, evalErr := page.Evaluate(sessionEgressScript)
		evaluated <- evaluation{value: value, err: evalErr}
	}()
	var value any
	select {
	case result := <-evaluated:
		if result.err != nil {
			return SessionEgress{}, fmt.Errorf("%w: %v", ErrSessionEgressUnverified, result.err)
		}
		value = result.value
	case <-ctx.Done():
		// Closing the owned page interrupts an in-flight evaluation; the
		// deferred closePage still guarantees cleanup on this path.
		return SessionEgress{}, ctx.Err()
	}
	if !m.sessionLinkStillBound(id, s) {
		return SessionEgress{}, ErrSessionLinkChanged
	}
	observation, ok := parseSessionEgressValue(value)
	if !ok {
		return SessionEgress{}, ErrSessionEgressUnverified
	}
	closePage()
	if closeErr != nil && !page.IsClosed() {
		return SessionEgress{}, fmt.Errorf("%w: temporary page could not be closed", ErrSessionEgressUnverified)
	}
	observation.Proxied = proxied
	return observation, nil
}

func parseSessionEgressValue(value any) (SessionEgress, bool) {
	object, ok := value.(map[string]any)
	if !ok {
		return SessionEgress{}, false
	}
	ip, ok := object["ip"].(string)
	if !ok {
		return SessionEgress{}, false
	}
	country, ok := object["country_code"].(string)
	if !ok {
		return SessionEgress{}, false
	}
	ip = strings.TrimSpace(ip)
	country = strings.ToUpper(strings.TrimSpace(country))
	if !validPublicEgressIP(ip) || !validSessionEgressCountry(country) {
		return SessionEgress{}, false
	}
	return SessionEgress{IP: ip, CountryCode: country}, true
}

func validSessionEgressCountry(value string) bool {
	if len(value) != 2 {
		return false
	}
	for _, character := range value {
		if character < 'A' || character > 'Z' {
			return false
		}
	}
	return true
}

// validPublicEgressIP mirrors the desktop's public-egress guard: private,
// loopback, link-local, multicast and special-purpose ranges are not egress.
func validPublicEgressIP(value string) bool {
	addr, err := netip.ParseAddr(value)
	if err != nil || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	if addr.Is4() {
		for _, prefix := range sessionEgressIPv4Exclusions {
			if prefix.Contains(addr) {
				return false
			}
		}
		return true
	}
	bytes := addr.As16()
	if bytes[0]&0xe0 != 0x20 {
		return false
	}
	for _, prefix := range sessionEgressIPv6Exclusions {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

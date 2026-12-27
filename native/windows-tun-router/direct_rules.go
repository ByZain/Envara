package main

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
)

type ipv4Range struct {
	start uint32
	end   uint32
}

type chinaRulesFile struct {
	Enabled   bool     `json:"enabled"`
	IPv4Cidrs []string `json:"ipv4Cidrs"`
	Domains   []string `json:"domains"`
}

type directRulesConfig struct {
	ChinaEnabled           bool     `json:"chinaEnabled"`
	ChinaRulesPath         string   `json:"chinaRulesPath"`
	CustomHosts            []string `json:"customHosts"`
	AttachedAppStrictProxy bool     `json:"attachedAppStrictProxy,omitempty"`
}

// directRuleMatcher performs fast, thread-safe matching against China Mainland
// IPv4 CIDRs / domain suffixes and custom user whitelist hosts / IPv4 CIDRs.
type directRuleMatcher struct {
	mu            sync.RWMutex
	ranges        []ipv4Range
	customRanges  []ipv4Range
	chinaDomains  map[string]struct{}
	customDomains map[string]struct{}
	strictProxy   bool
}

func newDirectRuleMatcher() *directRuleMatcher {
	return &directRuleMatcher{}
}

func addrToUint32(addr netip.Addr) (uint32, bool) {
	a := addr.Unmap()
	if !a.Is4() {
		return 0, false
	}
	b := a.As4()
	return binary.BigEndian.Uint32(b[:]), true
}

func prefixToRange(p netip.Prefix) (ipv4Range, bool) {
	p = p.Masked()
	if !p.IsValid() || !p.Addr().Is4() {
		return ipv4Range{}, false
	}
	start, ok := addrToUint32(p.Addr())
	if !ok {
		return ipv4Range{}, false
	}
	bits := p.Bits()
	var mask uint32
	if bits == 0 {
		mask = 0
	} else {
		mask = ^uint32(0) << uint(32-bits)
	}
	end := start | ^mask
	return ipv4Range{start: start, end: end}, true
}

func mergeIPv4Ranges(ranges []ipv4Range) []ipv4Range {
	if len(ranges) == 0 {
		return nil
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].start != ranges[j].start {
			return ranges[i].start < ranges[j].start
		}
		return ranges[i].end < ranges[j].end
	})
	merged := make([]ipv4Range, 0, len(ranges))
	cur := ranges[0]
	for _, r := range ranges[1:] {
		if r.start <= cur.end || (cur.end < ^uint32(0) && r.start == cur.end+1) {
			if r.end > cur.end {
				cur.end = r.end
			}
		} else {
			merged = append(merged, cur)
			cur = r
		}
	}
	merged = append(merged, cur)
	return merged
}

func (m *directRuleMatcher) update(cfg directRulesConfig) error {
	var customRawRanges []ipv4Range
	var chinaRawRanges []ipv4Range
	chinaDomains := make(map[string]struct{})
	customDomains := make(map[string]struct{})

	for _, item := range cfg.CustomHosts {
		entry := strings.ToLower(strings.TrimSpace(item))
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if p, err := netip.ParsePrefix(entry); err == nil {
				if r, ok := prefixToRange(p); ok {
					customRawRanges = append(customRawRanges, r)
				}
			}
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			if v, ok := addrToUint32(addr); ok {
				customRawRanges = append(customRawRanges, ipv4Range{start: v, end: v})
			}
			continue
		}
		customDomains[strings.Trim(entry, ".")] = struct{}{}
	}

	if cfg.ChinaEnabled && strings.TrimSpace(cfg.ChinaRulesPath) != "" {
		if data, err := os.ReadFile(cfg.ChinaRulesPath); err == nil {
			var doc chinaRulesFile
			if json.Unmarshal(data, &doc) == nil && doc.Enabled {
				for _, cidr := range doc.IPv4Cidrs {
					if p, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err == nil {
						if r, ok := prefixToRange(p); ok {
							chinaRawRanges = append(chinaRawRanges, r)
						}
					}
				}
				for _, dom := range doc.Domains {
					d := strings.ToLower(strings.Trim(strings.TrimSpace(dom), "."))
					if d != "" {
						chinaDomains[d] = struct{}{}
					}
				}
			}
		}
	}

	allRawRanges := make([]ipv4Range, 0, len(customRawRanges)+len(chinaRawRanges))
	allRawRanges = append(allRawRanges, customRawRanges...)
	allRawRanges = append(allRawRanges, chinaRawRanges...)

	merged := mergeIPv4Ranges(allRawRanges)
	customRanges := mergeIPv4Ranges(customRawRanges)
	m.mu.Lock()
	m.ranges = merged
	m.customRanges = customRanges
	m.chinaDomains = chinaDomains
	m.customDomains = customDomains
	m.strictProxy = cfg.AttachedAppStrictProxy
	m.mu.Unlock()
	return nil
}

func (m *directRuleMatcher) isStrictProxy() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	strict := m.strictProxy
	m.mu.RUnlock()
	return strict
}

func matchIPv4Ranges(ranges []ipv4Range, addr netip.Addr) bool {
	v, ok := addrToUint32(addr)
	if !ok {
		return false
	}
	if len(ranges) == 0 {
		return false
	}
	lo, hi := 0, len(ranges)-1
	for lo <= hi {
		mid := int(uint(lo+hi) >> 1)
		r := ranges[mid]
		if v < r.start {
			hi = mid - 1
		} else if v > r.end {
			lo = mid + 1
		} else {
			return true
		}
	}
	return false
}

func (m *directRuleMatcher) matchIP(addr netip.Addr) bool {
	m.mu.RLock()
	ranges := m.ranges
	m.mu.RUnlock()
	return matchIPv4Ranges(ranges, addr)
}

func (m *directRuleMatcher) matchCustomIP(addr netip.Addr) bool {
	m.mu.RLock()
	ranges := m.customRanges
	m.mu.RUnlock()
	return matchIPv4Ranges(ranges, addr)
}

func (m *directRuleMatcher) matchHost(host string) bool {
	cleaned := strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	if cleaned == "" {
		return false
	}
	if addr, err := netip.ParseAddr(cleaned); err == nil {
		return m.matchIP(addr)
	}
	m.mu.RLock()
	custom := m.customDomains
	china := m.chinaDomains
	m.mu.RUnlock()
	if _, ok := custom[cleaned]; ok {
		return true
	}
	if len(china) == 0 {
		return false
	}
	cur := cleaned
	for cur != "" {
		if _, ok := china[cur]; ok {
			return true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 {
			break
		}
		cur = cur[dot+1:]
	}
	return false
}

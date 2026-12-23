package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
)

// sniffHost extracts a TLS ClientHello SNI hostname or HTTP/1.x Host header
// from the initial bytes of an outbound TCP stream. Returns "" if unrecognized.
func sniffHost(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	if host := sniffTLSSNI(data); host != "" {
		return host
	}
	if host := sniffHTTPHost(data); host != "" {
		return host
	}
	return ""
}

func validDomainName(host string) bool {
	host = strings.TrimSpace(host)
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' {
			continue
		}
		return false
	}
	return strings.Contains(host, ".")
}

func sniffTLSSNI(data []byte) string {
	// TLS record header: 0x16 (Handshake), version 0x03 0x00..0x04, 2-byte length.
	if len(data) < 9 || data[0] != 0x16 || data[1] != 0x03 || data[2] > 0x04 {
		return ""
	}
	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	body := data[5:]
	if len(body) > recordLen {
		body = body[:recordLen]
	}
	// Handshake header: 0x01 (ClientHello), 3-byte length.
	if len(body) < 4 || body[0] != 0x01 {
		return ""
	}
	hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	hs := body[4:]
	if len(hs) > hsLen {
		hs = hs[:hsLen]
	}
	// ClientVersion (2) + Random (32) = 34 bytes
	if len(hs) < 35 {
		return ""
	}
	pos := 34
	// SessionID
	sessionIDLen := int(hs[pos])
	pos += 1 + sessionIDLen
	if pos+2 > len(hs) {
		return ""
	}
	// CipherSuites
	cipherLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + cipherLen
	if pos+1 > len(hs) {
		return ""
	}
	// CompressionMethods
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return ""
	}
	// Extensions
	extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	if pos+extTotal > len(hs) {
		extTotal = len(hs) - pos
	}
	exts := hs[pos : pos+extTotal]
	for len(exts) >= 4 {
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if extLen > len(exts) {
			return ""
		}
		if extType == 0x0000 { // server_name
			extData := exts[:extLen]
			if len(extData) < 5 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(extData[0:2]))
			list := extData[2:]
			if listLen < len(list) {
				list = list[:listLen]
			}
			for len(list) >= 3 {
				nameType := list[0]
				nameLen := int(binary.BigEndian.Uint16(list[1:3]))
				list = list[3:]
				if nameLen > len(list) {
					return ""
				}
				if nameType == 0x00 {
					host := string(list[:nameLen])
					if validDomainName(host) {
						return host
					}
					return ""
				}
				list = list[nameLen:]
			}
			return ""
		}
		exts = exts[extLen:]
	}
	return ""
}

var httpMethods = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("HEAD "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
}

func sniffHTTPHost(data []byte) string {
	matched := false
	for _, m := range httpMethods {
		if bytes.HasPrefix(data, m) {
			matched = true
			break
		}
	}
	if !matched {
		return ""
	}
	// Limit scan to first 4 KiB
	if len(data) > 4096 {
		data = data[:4096]
	}
	lines := bytes.Split(data, []byte("\n"))
	for i := 1; i < len(lines); i++ {
		line := bytes.TrimRight(lines[i], "\r")
		if len(line) == 0 {
			break
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(string(line[:colon])), "host") {
			continue
		}
		val := strings.TrimSpace(string(line[colon+1:]))
		if strings.HasPrefix(val, "[") {
			return ""
		}
		if idx := strings.LastIndexByte(val, ':'); idx > 0 {
			val = val[:idx]
		}
		if validDomainName(val) {
			return val
		}
		return ""
	}
	return ""
}

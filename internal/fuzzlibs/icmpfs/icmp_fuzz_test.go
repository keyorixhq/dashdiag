// SPDX-License-Identifier: BSD-3-Clause

// Package icmpfs fuzzes the hostile-packet parsers in golang.org/x/net that
// DashDiag reaches when it parses ICMP replies through pro-bing: an on-path
// attacker or a spoofing host fully controls these bytes.
//
// Oracle: no panic, no hang for the ICMP message parsers. The IP header parsers
// (FuzzParseIPv4Header, FuzzParseIPv6Header) additionally check every accepted
// header field against the fixed RFC 791 / RFC 8200 layout, read straight from the
// input bytes, and (IPv4) that Marshal then Parse reproduces the header.
package icmpfs

import (
	"bytes"
	"encoding/binary"
	"runtime"
	"testing"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// bsdHostOrder: see checkIPv4Layout.
var bsdHostOrder = runtime.GOOS == "darwin" || runtime.GOOS == "freebsd" || runtime.GOOS == "netbsd" || runtime.GOOS == "openbsd" || runtime.GOOS == "dragonfly"

const (
	protoICMP   = 1
	protoICMPv6 = 58
)

// FuzzParseMessageV4 drives icmp.ParseMessage for IPv4 ICMP.
func FuzzParseMessageV4(f *testing.F) {
	f.Add([]byte{8, 0, 0, 0, 0, 1, 0, 1})  // echo request
	f.Add([]byte{0, 0, 0, 0, 0, 1, 0, 1})  // echo reply
	f.Add([]byte{3, 1, 0, 0, 0, 0, 0, 0})  // dest unreachable
	f.Add([]byte{11, 0, 0, 0, 0, 0, 0, 0}) // time exceeded
	f.Fuzz(func(t *testing.T, data []byte) {
		if m, err := icmp.ParseMessage(protoICMP, data); err == nil && m != nil {
			// Round-trip: a successfully parsed message should marshal back.
			_, _ = m.Body.Marshal(protoICMP)
		}
	})
}

// FuzzParseMessageV6 drives icmp.ParseMessage for IPv6 ICMP.
func FuzzParseMessageV6(f *testing.F) {
	f.Add([]byte{128, 0, 0, 0, 0, 1, 0, 1}) // echo request
	f.Add([]byte{129, 0, 0, 0, 0, 1, 0, 1}) // echo reply
	f.Add([]byte{1, 0, 0, 0, 0, 0, 0, 0})   // dest unreachable
	f.Fuzz(func(t *testing.T, data []byte) {
		if m, err := icmp.ParseMessage(protoICMPv6, data); err == nil && m != nil {
			_, _ = m.Body.Marshal(protoICMPv6)
		}
	})
}

// checkIPv4Layout compares an accepted IPv4 header with the RFC 791 fixed layout read
// directly from b. Options and the checksum value are not recomputed: the checksum is
// compared as the 16 bits on the wire.
//
// skipHostOrder drops TotalLen, Flags and FragOff: both parsers read those two
// 16-bit words in host byte order on the BSDs and macOS (x/net icmp/ipv4.go and
// ipv4/header.go, the latter also adds the header length to TotalLen), so on those
// systems they are not the big-endian wire values. On Linux every field is checked.
func checkIPv4Layout(t *testing.T, who string, h *ipv4.Header, b []byte, skipHostOrder bool) {
	t.Helper()
	be := binary.BigEndian
	type field struct {
		name      string
		got, want int
	}
	for _, f := range []field{
		{"Version", h.Version, int(b[0] >> 4)},
		{"Len", h.Len, int(b[0]&0x0f) << 2},
		{"TOS", h.TOS, int(b[1])},
		{"TotalLen", h.TotalLen, int(be.Uint16(b[2:4]))},
		{"ID", h.ID, int(be.Uint16(b[4:6]))},
		{"Flags", int(h.Flags), int(b[6] >> 5)},
		{"FragOff", h.FragOff, int(be.Uint16(b[6:8]) & 0x1fff)},
		{"TTL", h.TTL, int(b[8])},
		{"Protocol", h.Protocol, int(b[9])},
		{"Checksum", h.Checksum, int(be.Uint16(b[10:12]))},
	} {
		if skipHostOrder && (f.name == "TotalLen" || f.name == "Flags" || f.name == "FragOff") {
			continue
		}
		if f.got != f.want {
			t.Fatalf("%s: IPv4 %s = %d, RFC 791 layout of the input says %d (input %x)", who, f.name, f.got, f.want, b)
		}
	}
	if !h.Src.Equal(b[12:16]) || !h.Dst.Equal(b[16:20]) {
		t.Fatalf("%s: IPv4 addresses %v -> %v differ from the input bytes (input %x)", who, h.Src, h.Dst, b)
	}
}

// FuzzParseIPv4Header drives both icmp.ParseIPv4Header and ipv4.ParseHeader on
// the inner-header bytes carried by ICMP error replies. Oracles: neither panics;
// every header either accepts matches the RFC 791 layout of the input; and a header
// ipv4.ParseHeader accepts survives Marshal then ParseHeader with the same fields.
func FuzzParseIPv4Header(f *testing.F) {
	f.Add([]byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8})
	// IHL 6: four option bytes, DF flag, fragment offset 0x123, non-zero checksum.
	f.Add([]byte{0x46, 0xb8, 0x01, 0x28, 0xab, 0xcd, 0x41, 0x23, 0x80, 0x11, 0xde, 0xad, 10, 0, 0, 1, 192, 0, 2, 9, 1, 2, 3, 4})
	f.Fuzz(func(t *testing.T, data []byte) {
		h1, err1 := icmp.ParseIPv4Header(data)
		h2, err2 := ipv4.ParseHeader(data)
		if err1 == nil {
			checkIPv4Layout(t, "icmp.ParseIPv4Header", h1, data, bsdHostOrder)
		}
		if err2 != nil {
			return
		}
		checkIPv4Layout(t, "ipv4.ParseHeader", h2, data, bsdHostOrder)
		if h2.Version != 4 {
			return // ParseHeader does not validate the version nibble; Marshal always writes 4
		}
		wire, err := h2.Marshal()
		if err != nil {
			return // Marshal refuses some parsed headers (option length); not a parse defect
		}
		h3, err := ipv4.ParseHeader(wire)
		if err != nil {
			t.Fatalf("Marshal output of an accepted header does not parse: %v (header %v, wire %x)", err, h2, wire)
		}
		// On the BSDs and macOS TotalLen, Flags and FragOff are host-order, not round-trip stable
		// (see checkIPv4Layout); they are compared on Linux only.
		hostOrderDiffers := !bsdHostOrder && (h3.TotalLen != h2.TotalLen || h3.Flags != h2.Flags || h3.FragOff != h2.FragOff)
		if h3.Version != h2.Version || h3.Len != h2.Len || h3.TOS != h2.TOS || hostOrderDiffers ||
			h3.ID != h2.ID || h3.TTL != h2.TTL ||
			h3.Protocol != h2.Protocol || h3.Checksum != h2.Checksum || !h3.Src.Equal(h2.Src) || !h3.Dst.Equal(h2.Dst) ||
			!bytes.Equal(h3.Options, h2.Options) {
			t.Fatalf("Marshal then Parse changed the header: %v -> %v (wire %x)", h2, h3, wire)
		}
	})
}

// FuzzParseIPv6Header drives ipv6.ParseHeader. Oracle: no panic, and an accepted
// header matches the RFC 8200 fixed layout of the input (version, traffic class,
// flow label, payload length, next header, hop limit, source and destination).
func FuzzParseIPv6Header(f *testing.F) {
	f.Add([]byte{0x60, 0, 0, 0, 0, 0, 58, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	// Traffic class 0xa5, flow label 0x5beef, payload 0x0102, next header 17, hop limit 255.
	f.Add(append([]byte{0x6a, 0x55, 0xbe, 0xef, 0x01, 0x02, 17, 255,
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
		0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}, 9, 9))
	f.Fuzz(func(t *testing.T, data []byte) {
		h, err := ipv6.ParseHeader(data)
		if err != nil {
			return
		}
		be := binary.BigEndian
		type field struct {
			name      string
			got, want int
		}
		for _, f := range []field{
			{"Version", h.Version, int(data[0] >> 4)},
			{"TrafficClass", h.TrafficClass, int(data[0]&0x0f)<<4 | int(data[1]>>4)},
			{"FlowLabel", h.FlowLabel, int(be.Uint32(data[0:4]) & 0x000fffff)},
			{"PayloadLen", h.PayloadLen, int(be.Uint16(data[4:6]))},
			{"NextHeader", h.NextHeader, int(data[6])},
			{"HopLimit", h.HopLimit, int(data[7])},
		} {
			if f.got != f.want {
				t.Fatalf("IPv6 %s = %d, RFC 8200 layout of the input says %d (input %x)", f.name, f.got, f.want, data)
			}
		}
		if !h.Src.Equal(data[8:24]) || !h.Dst.Equal(data[24:40]) {
			t.Fatalf("IPv6 addresses %v -> %v differ from the input bytes (input %x)", h.Src, h.Dst, data)
		}
	})
}

//go:build linux || darwin

package cmd

import (
	"crypto/x509"
	"encoding/pem"
	"strings"
	"sync"
	"testing"
	"time"
)

var gap2Once struct {
	sync.Once
	exp, good []byte
}

// FuzzGap2CertFile: a complete certificate in a file is always reported, and an
// expired one never as OK, whatever surrounds it.
func FuzzGap2CertFile(f *testing.F) {
	f.Add([]byte(""), []byte(""), true)
	f.Add([]byte("Bag Attributes\n  friendlyName: x\n"), []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), true)
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), []byte("\r\n"), false)
	f.Fuzz(func(t *testing.T, pre, post []byte, expired bool) {
		gap2Once.Do(func() {
			n := time.Now()
			gap2Once.exp, _ = tlsInputCert(t, "x", n.Add(-900*24*time.Hour), n.Add(-24*time.Hour))
			gap2Once.good, _ = tlsInputCert(t, "x", n.Add(-time.Hour), n.Add(400*24*time.Hour))
		})
		c := gap2Once.good
		if expired {
			c = gap2Once.exp
		}
		for rest := pre; ; {
			var bl *pem.Block
			if bl, rest = pem.Decode(rest); bl == nil {
				break
			}
			if _, err := x509.ParseCertificate(bl.Bytes); err == nil {
				t.Skip()
			}
		}
		if len(pre) > 0 && pre[len(pre)-1] != '\n' {
			pre = append(append([]byte{}, pre...), '\n')
		}
		rs := scanTLSBytes(t, append(append(append([]byte{}, pre...), c...), post...))
		if len(rs) == 0 {
			t.Fatalf("certificate not reported, prefix %q", pre)
		}
		for _, r := range rs {
			if expired && r.Level == "OK" {
				t.Fatalf("expired certificate is OK: %+v", r)
			}
		}
		last := rs[len(rs)-1]
		want := "OK"
		if expired {
			want = "CRIT"
		}
		if last.Level != want && last.Level != tlsLvlERR {
			t.Fatalf("level %s want %s (%+v), prefix %q", last.Level, want, last, pre)
		}
		// a trailer without a PEM marker (a block cut off after the certificate is
		// reported on purpose) does not change what is reported
		if !strings.Contains(string(post), "-----BEGIN ") {
			if len(rs) != len(scanTLSBytes(t, append(append(append([]byte{}, pre...), c...), "\n\n\n"...))) {
				t.Fatal("text after the certificate changed the result")
			}
		}
	})
}

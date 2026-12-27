//go:build linux || darwin

package cmd

// tls_certfile_input_test.go: what `dsd tls` makes of the files and endpoint
// lists it is given: not-yet-valid certificates, cut-off PEM, a whole chain,
// OpenSSL trusted certificates and an unreadable --endpoints-file.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// tlsInputCert returns a self-signed certificate (PEM) named cn, and a PKCS#8
// private key (PEM), valid from nb to na.
func tlsInputCert(t testing.TB, cn string, nb, na time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: nb, NotAfter: na}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
}

func scanTLSBytes(t testing.TB, b []byte) []certResult {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.pem")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return scanCertFile(p, 30, 7)
}

func concatPEM(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestScanCertFile_NotYetValidIsCrit(t *testing.T) {
	t.Parallel()
	now := time.Now()
	c, _ := tlsInputCert(t, "later.example", now.Add(48*time.Hour), now.Add(400*24*time.Hour))
	res := scanTLSBytes(t, c)
	if len(res) != 1 || res[0].Level != "CRIT" || !res[0].NotYetValid {
		t.Fatalf("a certificate valid only from +2 days must be CRIT and NotYetValid, got %+v", res)
	}
	info := buildTLSInfo(res, nil, 30)
	if info.Status != "critical" || len(info.Certs) != 1 || !info.Certs[0].NotYetValid || !strings.Contains(info.StatusReason, "not yet valid") {
		t.Fatalf("--json must say critical / not_yet_valid, got status %q reason %q certs %+v", info.Status, info.StatusReason, info.Certs)
	}
}

// Does not fire: a certificate that became valid a moment ago.
func TestScanCertFile_ValidNowIsOK(t *testing.T) {
	t.Parallel()
	now := time.Now()
	c, _ := tlsInputCert(t, "now.example", now.Add(-time.Minute), now.Add(400*24*time.Hour))
	res := scanTLSBytes(t, c)
	if len(res) != 1 || res[0].Level != "OK" || res[0].NotYetValid {
		t.Fatalf("want one OK result, got %+v", res)
	}
	if info := buildTLSInfo(res, nil, 30); info.Status != "ok" {
		t.Fatalf("status %q, want ok", info.Status)
	}
}

func TestScanCertFile_KeyThenTruncatedCertificateIsERR(t *testing.T) {
	t.Parallel()
	now := time.Now()
	c, k := tlsInputCert(t, "cut.example", now.Add(-time.Hour), now.Add(400*24*time.Hour))
	res := scanTLSBytes(t, concatPEM(k, c[:len(c)/2]))
	if len(res) != 1 || res[0].Level != tlsLvlERR || !strings.Contains(res[0].Err, "truncated") {
		t.Fatalf("a key followed by a cut-off certificate must be ERR, got %+v", res)
	}
}

// Does not fire: a file that holds only a key is skipped without a word.
func TestScanCertFile_KeyOnlyStaysSkipped(t *testing.T) {
	t.Parallel()
	_, k := tlsInputCert(t, "key.example", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if res := scanTLSBytes(t, k); res != nil {
		t.Fatalf("a key-only file must give no result, got %+v", res)
	}
}

func TestScanCertFile_GoodCertThenTruncatedBlockReportsBoth(t *testing.T) {
	t.Parallel()
	now := time.Now()
	good, _ := tlsInputCert(t, "good.example", now.Add(-time.Hour), now.Add(400*24*time.Hour))
	other, _ := tlsInputCert(t, "other.example", now.Add(-time.Hour), now.Add(400*24*time.Hour))
	res := scanTLSBytes(t, concatPEM(good, other[:len(other)/2]))
	var errs, oks int
	for _, r := range res {
		switch r.Level {
		case tlsLvlERR:
			errs++
		case "OK":
			oks++
		}
	}
	if errs != 1 || oks != 1 {
		t.Fatalf("want one OK (the complete certificate) and one ERR (the cut-off one), got %+v", res)
	}
}

func TestScanCertFile_ExpiredIntermediateIsNamed(t *testing.T) {
	t.Parallel()
	now := time.Now()
	leaf, _ := tlsInputCert(t, "leaf.example", now.Add(-time.Hour), now.Add(400*24*time.Hour))
	inter, _ := tlsInputCert(t, "Old Intermediate", now.Add(-900*24*time.Hour), now.Add(-24*time.Hour))
	root, _ := tlsInputCert(t, "Root", now.Add(-time.Hour), now.Add(3000*24*time.Hour))
	res := scanTLSBytes(t, concatPEM(leaf, inter, root))
	if len(res) != 1 || res[0].Level != "CRIT" {
		t.Fatalf("an expired intermediate must make the file CRIT, got %+v", res)
	}
	if !strings.Contains(res[0].Subject, "Old Intermediate") || !strings.Contains(res[0].Subject, "certificate 2 of 3") {
		t.Fatalf("the result must name the certificate at fault, got subject %q", res[0].Subject)
	}
}

// Does not fire: a normal fullchain keeps the one-line leaf result.
func TestScanCertFile_HealthyFullchainStaysOneLeafLine(t *testing.T) {
	t.Parallel()
	now := time.Now()
	leaf, _ := tlsInputCert(t, "leaf.example", now.Add(-time.Hour), now.Add(80*24*time.Hour))
	inter, _ := tlsInputCert(t, "Intermediate", now.Add(-time.Hour), now.Add(900*24*time.Hour))
	root, _ := tlsInputCert(t, "Root", now.Add(-time.Hour), now.Add(3000*24*time.Hour))
	res := scanTLSBytes(t, concatPEM(leaf, inter, root))
	if len(res) != 1 || res[0].Level != "OK" || res[0].Subject != "leaf.example" || res[0].DaysLeft < 79 {
		t.Fatalf("want one OK result for the leaf, got %+v", res)
	}
}

func TestScanCertFile_ExpiringLeafBeatsHealthyChain(t *testing.T) {
	t.Parallel()
	now := time.Now()
	leaf, _ := tlsInputCert(t, "leaf.example", now.Add(-time.Hour), now.Add(3*24*time.Hour))
	inter, _ := tlsInputCert(t, "Intermediate", now.Add(-time.Hour), now.Add(900*24*time.Hour))
	res := scanTLSBytes(t, concatPEM(leaf, inter))
	if len(res) != 1 || res[0].Level != "CRIT" || res[0].Subject != "leaf.example" {
		t.Fatalf("an expiring leaf must be reported as the leaf, got %+v", res)
	}
}

func TestScanCertFile_TrustedCertificate(t *testing.T) {
	t.Parallel()
	now := time.Now()
	for _, tc := range []struct {
		name   string
		nb, na time.Time
		level  string
	}{
		{"expired", now.Add(-900 * 24 * time.Hour), now.Add(-24 * time.Hour), "CRIT"},
		{"healthy", now.Add(-time.Hour), now.Add(400 * 24 * time.Hour), "OK"},
	} {
		c, _ := tlsInputCert(t, "trusted.example", tc.nb, tc.na)
		blk, _ := pem.Decode(c)
		// OpenSSL appends the trust settings (a DER SEQUENCE) after the certificate.
		aux, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}})
		if err != nil {
			t.Fatal(err)
		}
		trusted := pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: append(append([]byte{}, blk.Bytes...), aux...)})
		res := scanTLSBytes(t, trusted)
		if len(res) != 1 || res[0].Level != tc.level || res[0].Subject != "trusted.example" {
			t.Errorf("%s TRUSTED CERTIFICATE: want one %s result for trusted.example, got %+v", tc.name, tc.level, res)
		}
	}
}

func TestScanCertFile_UndecodableTrustedCertificateIsERR(t *testing.T) {
	t.Parallel()
	bad := pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: []byte("not a certificate")})
	res := scanTLSBytes(t, bad)
	if len(res) != 1 || res[0].Level != tlsLvlERR {
		t.Fatalf("want one ERR, got %+v", res)
	}
}

func TestRunTLS_EndpointsFileErrors(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.txt")
	comments := filepath.Join(dir, "comments.txt")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(comments, []byte("# nothing yet\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(dir, "missing.txt"), dir, empty, comments} {
		c := newBareTLSCmd()
		_ = c.Flags().Set("endpoints-file", p)
		_ = c.Flags().Set("json", "true")
		var err error
		out := captureStdout(t, func() { err = runTLS(c, nil) })
		if err == nil || !strings.Contains(err.Error(), "--endpoints-file") {
			t.Errorf("%s: want an --endpoints-file error, got %v", p, err)
		}
		if out != "" {
			t.Errorf("%s: wrote %q although the endpoints file is unusable", p, out)
		}
	}
}

func TestRunTLS_NotYetValidJSONStatus(t *testing.T) {
	now := time.Now()
	c, _ := tlsInputCert(t, "later.example", now.Add(48*time.Hour), now.Add(400*24*time.Hour))
	p := filepath.Join(t.TempDir(), "later.pem")
	if err := os.WriteFile(p, c, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := newBareTLSCmd()
	_ = cmd.Flags().Set("json", "true")
	out := captureStdout(t, func() {
		if err := runTLS(cmd, []string{p}); err != nil {
			t.Fatal(err)
		}
	})
	var ti models.TLSInfo
	if err := json.Unmarshal([]byte(out), &ti); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if ti.Status != "critical" {
		t.Fatalf("status %q, want critical:\n%s", ti.Status, out)
	}
}

func TestRemoteChainResult_JudgesWholeChain(t *testing.T) {
	t.Parallel()
	chain := []models.CertInfo{
		{Subject: "leaf.example", ExpiresIn: 80, NotAfter: "2027-03-01", IsSelfSigned: false},
		{Subject: "Old Intermediate", ExpiresIn: -3, NotAfter: "2026-12-20"},
		{Subject: "Root", ExpiresIn: 2000, NotAfter: "2032-01-01", IsSelfSigned: true},
	}
	r := remoteChainResult("host:443", chain, 30, 7)
	if r.Level != "CRIT" || !strings.Contains(r.Subject, "Old Intermediate") || !strings.Contains(r.Subject, "certificate 2 of 3") || !r.Remote {
		t.Fatalf("an expired presented intermediate must be CRIT and named, got %+v", r)
	}
	// Does not fire: a healthy chain is the one leaf line, as before.
	chain[1].ExpiresIn = 900
	r = remoteChainResult("host:443", chain, 30, 7)
	if r.Level != "OK" || r.Subject != "leaf.example" || r.DaysLeft != 80 || r.SelfSigned {
		t.Fatalf("a healthy chain must read as its leaf, got %+v", r)
	}
	// A self-signed leaf alone stays flagged.
	if r = remoteChainResult("h:1", []models.CertInfo{{Subject: "x", ExpiresIn: 80, IsSelfSigned: true}}, 30, 7); !r.SelfSigned {
		t.Fatalf("self-signed leaf lost its flag: %+v", r)
	}
}

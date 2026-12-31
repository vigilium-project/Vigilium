package echange

import (
	"crypto/tls"
	"testing"
)

func TestEchange(t *testing.T) {
	cs := tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}
	if n := TLS(cs); n != "TLS 1.3, X25519MLKEM768" || !Hybride(n) {
		t.Fatal(n)
	}
	cs.CurveID = tls.CurveP256
	if n := TLS(cs); Hybride(n) || Phrase(n) == n {
		t.Fatal(n)
	}
	if !Hybride("mlkem768x25519-sha256") || Hybride("curve25519-sha256") || Phrase("") != "" || TLS(tls.ConnectionState{}) != "" {
		t.Fatal("classement faux")
	}
	for g, voulu := range map[string]string{
		"": "", "http2debug=1": "", "tlsmlkem=1": "",
		"tlsmlkem=0":                            "tlsmlkem=0",
		"http2debug=1, tls10server=1,tls3des=1": "tls10server=1, tls3des=1",
	} {
		if r := Affaibli(g); r != voulu {
			t.Errorf("%q : %q", g, r)
		}
	}
}

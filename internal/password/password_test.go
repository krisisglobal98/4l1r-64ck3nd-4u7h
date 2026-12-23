package password

import (
	"strings"
	"testing"
)

func TestHashAndVerify(t *testing.T) {
	h, err := Hash("Rahasia2026")
	if err != nil || !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("hash %q %v", h, err)
	}
	if h2, _ := Hash("Rahasia2026"); h2 == h {
		t.Fatal("salted: two hashes of one password differ")
	}
	if ok, _ := Verify("Rahasia2026", h); !ok {
		t.Fatal("right password")
	}
	if ok, _ := Verify("rahasia2026", h); ok {
		t.Fatal("wrong password")
	}
	if ok, _ := Verify(strings.Repeat("a", 300), h); ok {
		t.Fatal("over-long input")
	}
	if _, err := Verify("x", "md5$abc"); err == nil {
		t.Fatal("unknown format")
	}
}

func TestRules(t *testing.T) {
	r := Rules{MinLength: 8, RequireUppercase: true, RequireNumber: true, RequireSymbol: true}
	for pw, want := range map[string]string{"Ab1!": "Minimal 8 karakter", "abcdefg1!": "Huruf besar (A–Z)", "Abcdefgh!": "Angka (0–9)", "Abcdefg12": "Simbol (!@#…)", "Abcdefg1!": ""} {
		if got := r.Problem(pw); got != want {
			t.Errorf("%q: %q, want %q", pw, got, want)
		}
	}
}

// Vectors made with Python's hashlib (sha1(salt + password.encode("utf-16le"))), independent of the Go code.
func TestLegacyASPNetSHA1(t *testing.T) {
	for _, c := range []struct{ pw, salt, sum string }{
		{"Rahasia#123", "plUpCVaqbWQcLZ+pg6bSeg==", "qM26OWZcWkNhdb3I8x4dJtFPvfo="},
		{"pässwörd€", "wJXV0STLjuuweqIwI81FDg==", "9DmYhaIFQSmvcA/r1XTJiLy666c="},
		{"12345678", "avOLc45Ot/rfDwEtSSrQMw==", "mE+hlKVM6LfUCIs2BHlL1nV5dUU="},
	} {
		h, err := Legacy(c.salt, c.sum)
		if err != nil || !IsLegacy(h) {
			t.Fatalf("legacy hash of %q: %v %q", c.pw, err, h)
		}
		if ok, err := Verify(c.pw, h); !ok || err != nil {
			t.Errorf("the right password %q was refused: %v", c.pw, err)
		}
		if ok, _ := Verify(c.pw+"x", h); ok {
			t.Errorf("a wrong password was accepted for %q", c.pw)
		}
		if ok, _ := Verify(strings.ToUpper(c.pw), h); ok && strings.ToUpper(c.pw) != c.pw {
			t.Errorf("case must matter for %q", c.pw)
		}
	}
	for _, bad := range [][2]string{{"", ""}, {"abc", "def"}, {"plUpCVaqbWQcLZ+pg6bSeg==", "AAAA"}, {"AAAA", "qM26OWZcWkNhdb3I8x4dJtFPvfo="}} {
		if _, err := Legacy(bad[0], bad[1]); err == nil {
			t.Errorf("accepted malformed legacy values %v", bad)
		}
	}
	if _, err := Verify("x", "$aspnet-sha1$broken"); err == nil {
		t.Error("a broken legacy hash must be an error, not a mismatch that looks like a wrong password")
	}
}

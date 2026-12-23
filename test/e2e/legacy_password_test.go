//go:build e2e

// Passwords carried over from the old application (ASP.NET Membership, SHA-1 + salt): a person signs in with the old
// password, gives an email and chooses a new password at once, and from then on only the new one counts.
// Positive and negative. The salt and hash are Python's sha1(salt + password.encode("utf-16le")), not the service's code.
package e2e

import (
	"fmt"
	"testing"
)

const (
	legacyPw   = "Rahasia#123"
	legacySalt = "plUpCVaqbWQcLZ+pg6bSeg=="
	legacySum  = "qM26OWZcWkNhdb3I8x4dJtFPvfo="
)

func legacyUser(t testing.TB, a *client, username string) {
	t.Helper()
	userSeq.Lock()
	userSeq.n++
	n := userSeq.n
	userSeq.Unlock()
	must(t, a.do(t, "POST", "/users", map[string]any{"username": username, "name": fmt.Sprint("Pengguna Lama ", n), "role": "viewer", "levelCode": "OPERATIONAL_UNIT",
		"companyCode": "C11", "operationalUnitCode": "C11-E1", "password": "Sementara2026x"}), 201)
}

func importLegacy(t testing.TB, a *client, items ...map[string]any) resp {
	t.Helper()
	return a.do(t, "POST", "/users/legacy-passwords", map[string]any{"items": items})
}

func TestLegacyPasswords(t *testing.T) {
	a := admin(t)

	t.Run("LP01 the old password signs in, asks for an email and a new password; then only the new one works", func(t *testing.T) {
		legacyUser(t, a, "lama.satu")
		r := must(t, importLegacy(t, a, map[string]any{"username": "Lama.Satu", "salt": legacySalt, "hash": legacySum}), 200)
		if r.Obj["imported"] != 1.0 {
			t.Fatalf("import: %s", r.Raw)
		}
		c := newClient()
		if x := c.login(t, "lama.satu", "Sementara2026x"); x.Status != 401 {
			t.Errorf("the temporary password must stop working once the old one is carried over: %d", x.Status)
		}
		if x := c.login(t, "lama.satu", "Rahasia#124"); x.Status != 401 {
			t.Errorf("a wrong old password: %d", x.Status)
		}
		in := must(t, c.login(t, "lama.satu", legacyPw), 200)
		if in.Obj["mustChangePassword"] != "first" {
			t.Errorf("must change: %v", in.Obj["mustChangePassword"])
		}
		if u, _ := in.Obj["user"].(map[string]any); u["hasEmail"] != false {
			t.Errorf("no email on file yet: %v", u)
		}
		if x := c.do(t, "GET", "/users", nil); x.Status != 403 || x.str("code") != "MUST_CHANGE_PASSWORD" {
			t.Errorf("blocked until the change: %d %s", x.Status, x.Raw)
		}
		if x := c.do(t, "POST", "/auth/password/change", map[string]any{"next": "Baru2026xyz"}); want(t, x, 422) && x.problem("email") == "" {
			t.Errorf("an email is asked for: %s", x.Raw)
		}
		if x := c.do(t, "POST", "/auth/password/change", map[string]any{"next": "Baru2026xyz", "email": "bukan-email"}); want(t, x, 422) && x.problem("email") == "" {
			t.Errorf("a bad email: %s", x.Raw)
		}
		if x := c.do(t, "POST", "/auth/password/change", map[string]any{"next": "pendek", "email": "lama.satu@example.com"}); want(t, x, 422) && x.problem("next") == "" {
			t.Errorf("a weak password: %s", x.Raw)
		}
		if x := c.do(t, "POST", "/auth/password/change", map[string]any{"next": legacyPw, "email": "lama.satu@example.com"}); want(t, x, 422) && x.problem("next") != "Password baru harus berbeda dari yang lama." {
			t.Errorf("the old password again: %s", x.Raw)
		}
		must(t, c.do(t, "POST", "/auth/password/change", map[string]any{"next": "Baru2026xyz", "email": "Lama.Satu@Example.com"}), 204)

		d := newClient()
		if x := d.login(t, "lama.satu", legacyPw); x.Status != 401 {
			t.Errorf("the old password must not work after the change: %d", x.Status)
		}
		out := must(t, d.login(t, "lama.satu", "Baru2026xyz"), 200)
		if out.Obj["mustChangePassword"] != nil {
			t.Errorf("after: %s", out.Raw)
		}
		if u, _ := out.Obj["user"].(map[string]any); u["hasEmail"] != true {
			t.Errorf("email kept: %v", u)
		}
		must(t, newClient().login(t, "lama.satu@example.com", "Baru2026xyz"), 200) // the email, lower-cased, signs in too
	})

	t.Run("LP02 an email another person uses is refused, and the person stays able to try again", func(t *testing.T) {
		legacyUser(t, a, "lama.dua")
		must(t, importLegacy(t, a, map[string]any{"username": "lama.dua", "salt": legacySalt, "hash": legacySum}), 200)
		c := newClient()
		must(t, c.login(t, "lama.dua", legacyPw), 200)
		if x := c.do(t, "POST", "/auth/password/change", map[string]any{"next": "Baru2026xyz", "email": "lama.satu@example.com"}); want(t, x, 422) && x.problem("email") == "" {
			t.Errorf("duplicate email: %s", x.Raw)
		}
		must(t, c.do(t, "POST", "/auth/password/change", map[string]any{"next": "Baru2026xyz", "email": "lama.dua@example.com"}), 204)
	})

	t.Run("LP03 only a person who has not chosen a password is changed; every skip says why", func(t *testing.T) {
		chosen, _ := newUser(t, a, "viewer") // already changed its own password
		legacyUser(t, a, "lama.tiga")
		r := must(t, importLegacy(t, a,
			map[string]any{"username": chosen, "salt": legacySalt, "hash": legacySum},
			map[string]any{"username": "tidak.ada", "salt": legacySalt, "hash": legacySum},
			map[string]any{"username": "lama.tiga", "salt": "bukan base64!", "hash": legacySum},
			map[string]any{"username": "lama.tiga", "salt": legacySalt, "hash": legacySum},
		), 200)
		reasons := map[string]string{}
		for _, s := range r.Obj["skipped"].([]any) {
			m := s.(map[string]any)
			reasons[fmt.Sprint(m["username"])+"|"+fmt.Sprint(m["reason"])] = "x"
		}
		for _, k := range []string{chosen + "|sudah memilih password sendiri", "tidak.ada|tidak ada di perusahaan ini", "lama.tiga|data tidak sah"} {
			if reasons[k] == "" {
				t.Errorf("missing skip %q in %s", k, r.Raw)
			}
		}
		if r.Obj["imported"] != 1.0 {
			t.Errorf("imported: %s", r.Raw)
		}
		// A person who chose their own password keeps it.
		must(t, newClient().login(t, chosen, "Tetap2026x"), 200)
		// Carrying the same password over again is allowed until the person changes it, and changes nothing else.
		must(t, importLegacy(t, a, map[string]any{"username": "lama.tiga", "salt": legacySalt, "hash": legacySum}), 200)
		must(t, newClient().login(t, "lama.tiga", legacyPw), 200)
	})

	t.Run("LP04 a wrong old password counts as a failed sign-in and locks the account like any other", func(t *testing.T) {
		legacyUser(t, a, "lama.empat")
		must(t, importLegacy(t, a, map[string]any{"username": "lama.empat", "salt": legacySalt, "hash": legacySum}), 200)
		c := newClient()
		last := resp{}
		for i := 0; i < 12 && last.Status != 423 && last.Status != 429; i++ {
			last = c.login(t, "lama.empat", "salah-terus")
		}
		if last.Status != 423 && last.Status != 429 && last.str("code") != "LOCKED" {
			t.Errorf("never locked: %d %s", last.Status, last.Raw)
		}
	})

	t.Run("LP05 the carry-over needs the right to update users, and a signed-in caller", func(t *testing.T) {
		viewer, _ := newUser(t, a, "viewer")
		v := newClient()
		must(t, v.login(t, viewer, "Tetap2026x"), 200)
		if x := importLegacy(t, v, map[string]any{"username": "lama.satu", "salt": legacySalt, "hash": legacySum}); x.Status != 403 {
			t.Errorf("viewer: %d %s", x.Status, x.Raw)
		}
		if x := importLegacy(t, newClient(), map[string]any{"username": "lama.satu", "salt": legacySalt, "hash": legacySum}); x.Status != 401 {
			t.Errorf("no token: %d", x.Status)
		}
		if x := a.do(t, "POST", "/users/legacy-passwords", map[string]any{"items": []any{}}); x.Status != 422 {
			t.Errorf("empty list: %d", x.Status)
		}
	})
}

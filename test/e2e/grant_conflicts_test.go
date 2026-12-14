//go:build e2e

// Konflik Hak (Accounting K13: blocked): pairs of rights one account never holds together. Positive, negative.
package e2e

import (
	"strings"
	"testing"
)

func TestGrantConflicts(t *testing.T) {
	a := admin(t)

	t.Run("GC01 every company has the Accounting pairs", func(t *testing.T) {
		list := must(t, a.do(t, "GET", "/grant-conflicts", nil), 200).List
		var found bool
		for _, c := range list {
			if c["menuA"] == "acct.journal" && c["actionA"] == "create" && c["menuB"] == "acct.journal" && c["actionB"] == "approve" {
				found = true
			}
		}
		if !found {
			t.Fatalf("pairs %v", list)
		}
	})

	t.Run("GC02 a role holding both sides is refused", func(t *testing.T) {
		code := must(t, a.do(t, "POST", "/roles", map[string]any{"name": "Akuntan Serba Bisa"}), 201).str("code")
		x := a.do(t, "PUT", "/roles/"+code+"/permissions", map[string]any{"grants": map[string]any{"acct.journal": []string{"read", "create", "approve"}}})
		if x.Status != 409 || x.str("code") != "GRANT_CONFLICT" || !strings.Contains(x.str("message"), "menyetujui jurnal") {
			t.Errorf("one role %d %s", x.Status, x.Raw)
		}
	})

	t.Run("GC02b cash documents: the maker does not approve (KH003)", func(t *testing.T) {
		code := must(t, a.do(t, "POST", "/roles", map[string]any{"name": "Kasir Serba Bisa"}), 201).str("code")
		x := a.do(t, "PUT", "/roles/"+code+"/permissions", map[string]any{"grants": map[string]any{"acct.cash": []string{"read", "create", "approve"}}})
		if x.Status != 409 || x.str("code") != "GRANT_CONFLICT" || !strings.Contains(x.str("message"), "kas & bank") {
			t.Errorf("cash role %d %s", x.Status, x.Raw)
		}
		must(t, a.do(t, "PUT", "/roles/"+code+"/permissions", map[string]any{"grants": map[string]any{"acct.cash": []string{"read", "create", "submit"},
			"acct.bankStatement": []string{"read", "upload"}, "acct.reconciliation": []string{"read", "update"}}}), 200)
	})

	t.Run("GC03 two roles that together hold both sides cannot meet in one account", func(t *testing.T) {
		maker := must(t, a.do(t, "POST", "/roles", map[string]any{"name": "Pembuat Jurnal"}), 201).str("code")
		must(t, a.do(t, "PUT", "/roles/"+maker+"/permissions", map[string]any{"grants": map[string]any{"acct.journal": []string{"read", "create", "submit"}}}), 200)
		checker := must(t, a.do(t, "POST", "/roles", map[string]any{"name": "Penyetuju Jurnal"}), 201).str("code")
		must(t, a.do(t, "PUT", "/roles/"+checker+"/permissions", map[string]any{"grants": map[string]any{"acct.journal": []string{"read", "approve"}}}), 200)
		u, id := newUser(t, a, maker)
		x := a.do(t, "PUT", "/users/"+id, map[string]any{"username": u, "name": "Pengguna Uji", "role": maker, "extraRoles": []string{checker},
			"levelCode": "OPERATIONAL_UNIT", "companyCode": "C11", "operationalUnitCode": "C11-E1"})
		if x.Status != 409 || !strings.Contains(x.str("message"), u) {
			t.Errorf("extra role %d %s", x.Status, x.Raw)
		}
		// widening the maker role to approve is refused too, naming the account
		y := a.do(t, "PUT", "/roles/"+maker+"/permissions", map[string]any{"grants": map[string]any{"acct.journal": []string{"read", "create", "approve"}}})
		if y.Status != 409 {
			t.Errorf("widened role %d %s", y.Status, y.Raw)
		}
		// Admin is the system administrator, not checked
		must(t, a.do(t, "PUT", "/users/"+id, map[string]any{"username": u, "name": "Pengguna Uji", "role": "admin", "extraRoles": []string{maker, checker},
			"levelCode": "OPERATIONAL_UNIT", "companyCode": "C11", "operationalUnitCode": "C11-E1"}), 200)
	})

	t.Run("GC04 a company may add its own pair; a pair already broken is refused until put right", func(t *testing.T) {
		c := must(t, a.do(t, "POST", "/grant-conflicts", map[string]any{"name": "Kas dan rekonsiliasi", "menuA": "acct.period", "actionA": "update",
			"menuB": "acct.exception", "actionB": "update"}), 201)
		if c.str("code") == "" || c.Obj["active"] != true {
			t.Errorf("pair %s", c.Raw)
		}
		if x := a.do(t, "POST", "/grant-conflicts", map[string]any{"name": "Dobel", "menuA": "acct.exception", "actionA": "update", "menuB": "acct.period", "actionB": "update"}); x.Status != 409 {
			t.Errorf("same pair reversed %d", x.Status)
		}
		if x := a.do(t, "POST", "/grant-conflicts", map[string]any{"name": "Salah", "menuA": "x.y", "actionA": "read", "menuB": "acct.period", "actionB": "update"}); x.Status != 422 {
			t.Errorf("unknown menu %d", x.Status)
		}
		both := must(t, a.do(t, "POST", "/roles", map[string]any{"name": "Dua Hak"}), 201).str("code")
		must(t, a.do(t, "PUT", "/roles/"+both+"/permissions", map[string]any{"grants": map[string]any{"acct.audit": []string{"read", "export"}, "acct.report": []string{"read", "export"}}}), 200)
		u, _ := newUser(t, a, both)
		if x := a.do(t, "POST", "/grant-conflicts", map[string]any{"name": "Audit dan laporan", "menuA": "acct.audit", "actionA": "export", "menuB": "acct.report", "actionB": "export"}); x.Status != 409 || !strings.Contains(x.str("message"), u) {
			t.Errorf("already broken %d %s", x.Status, x.Raw)
		}
		if x := a.do(t, "DELETE", "/grant-conflicts/"+c.str("id"), nil); x.Status != 204 {
			t.Errorf("delete %d", x.Status)
		}
	})

	t.Run("GC05 only who manages roles manages the pairs", func(t *testing.T) {
		u, _ := newUser(t, a, "viewer")
		c := newClient()
		must(t, c.login(t, u, "Tetap2026x"), 200)
		if x := c.do(t, "POST", "/grant-conflicts", map[string]any{"name": "Coba", "menuA": "acct.period", "actionA": "update", "menuB": "acct.audit", "actionB": "read"}); x.Status != 403 {
			t.Errorf("viewer %d", x.Status)
		}
	})
}

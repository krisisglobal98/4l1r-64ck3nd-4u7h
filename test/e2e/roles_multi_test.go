//go:build e2e

package e2e

import (
	"fmt"
	"slices"
	"testing"
)

// More than one role per member: the access is the union of every active role; Admin stays guarded.
func TestMultipleRoles(t *testing.T) {
	a := admin(t)
	newRole := func(name string, grants map[string]any) string {
		code := must(t, a.do(t, "POST", "/roles", map[string]any{"name": name}), 201).str("code")
		must(t, a.do(t, "PUT", "/roles/"+code+"/permissions", map[string]any{"grants": grants}), 200)
		return code
	}
	r1 := newRole("Arsiparis", map[string]any{"pm.orgUnit": []string{"read", "export"}})
	r2 := newRole("Admin Arsip Unit", map[string]any{"pm.orgUnit": []string{"read", "create"}, "ess.service": []string{"read"}})
	u, id := newUser(t, a, r1)

	t.Run("MR01 additional roles: stored without the primary, unknown ones refused", func(t *testing.T) {
		x := a.do(t, "PUT", "/users/"+id, map[string]any{"username": u, "name": "Pengguna Uji", "role": r1, "extraRoles": []string{"tidak-ada"},
			"levelCode": "OPERATIONAL_UNIT", "companyCode": "C11", "operationalUnitCode": "C11-E1"})
		if x.Status != 422 || x.problem("extraRoles") == "" {
			t.Fatalf("unknown role: %d %s", x.Status, x.Raw)
		}
		r := must(t, a.do(t, "PUT", "/users/"+id, map[string]any{"username": u, "name": "Pengguna Uji", "role": r1, "extraRoles": []string{r2, r1, r2},
			"levelCode": "OPERATIONAL_UNIT", "companyCode": "C11", "operationalUnitCode": "C11-E1"}), 200)
		if fmt.Sprint(r.Obj["extraRoles"]) != fmt.Sprintf("[%s]", r2) || r.str("role") != r1 {
			t.Fatalf("saved %s", r.Raw)
		}
		// An update that does not send extraRoles keeps them.
		r = must(t, a.do(t, "PUT", "/users/"+id, map[string]any{"username": u, "name": "Pengguna Uji Dua", "role": r1,
			"levelCode": "OPERATIONAL_UNIT", "companyCode": "C11", "operationalUnitCode": "C11-E1"}), 200)
		if fmt.Sprint(r.Obj["extraRoles"]) != fmt.Sprintf("[%s]", r2) {
			t.Fatalf("kept %s", r.Raw)
		}
	})

	t.Run("MR02 the access is the union of the roles, in catalog order; the token names every role", func(t *testing.T) {
		c := newClient()
		res := must(t, c.login(t, u, "Tetap2026x"), 200)
		acc := res.Obj["access"].(map[string]any)
		g := acc["grants"].(map[string]any)
		if fmt.Sprint(g["pm.orgUnit"]) != "[read create export]" || fmt.Sprint(g["ess.service"]) != "[read]" || acc["full"] != false {
			t.Fatalf("access %v", acc)
		}
		if fmt.Sprint(acc["roles"]) != fmt.Sprintf("[%s %s]", r1, r2) || acc["role"] != r1 {
			t.Fatalf("roles %v", acc["roles"])
		}
		cl := tokenClaims(t, res.str("token"))
		if cl["role"] != r1 || fmt.Sprint(cl["roles"]) != fmt.Sprintf("[%s %s]", r1, r2) {
			t.Fatalf("claims %v", cl)
		}
	})

	t.Run("MR03 a role used as an additional role cannot be deleted or switched off; an inactive role is not given", func(t *testing.T) {
		if x := a.do(t, "DELETE", "/roles/"+r2, nil); x.Status != 409 {
			t.Fatalf("delete in use: %d %s", x.Status, x.Raw)
		}
		if x := a.do(t, "PUT", "/roles/"+r2, map[string]any{"name": "Admin Arsip Unit", "active": false}); x.Status != 422 || x.problem("active") == "" {
			t.Fatalf("deactivate in use: %d %s", x.Status, x.Raw)
		}
		off := newRole("Peran Nonaktif", map[string]any{"pm.orgUnit": []string{"read"}})
		must(t, a.do(t, "PUT", "/roles/"+off, map[string]any{"name": "Peran Nonaktif", "active": false}), 200)
		x := a.do(t, "POST", "/users", map[string]any{"username": "multirole_baru", "name": "Baru", "role": "viewer", "extraRoles": []string{off},
			"levelCode": "COMPANY", "companyCode": "C11", "password": "Awal2026x"})
		if x.Status != 422 || x.problem("extraRoles") == "" {
			t.Fatalf("inactive role given: %d %s", x.Status, x.Raw)
		}
	})

	t.Run("MR04 only an Admin gives the Admin role; an additional Admin role gives full access", func(t *testing.T) {
		r3 := newRole("Pengelola Akun", map[string]any{"auth.users": []string{"read", "create", "update"}})
		m, _ := newUser(t, a, r3)
		c := newClient()
		must(t, c.login(t, m, "Tetap2026x"), 200)
		x := c.do(t, "PUT", "/users/"+id, map[string]any{"username": u, "name": "Pengguna Uji", "role": r1, "extraRoles": []string{r2, "admin"},
			"levelCode": "OPERATIONAL_UNIT", "companyCode": "C11", "operationalUnitCode": "C11-E1"})
		if x.Status != 422 || x.problem("extraRoles") == "" {
			t.Fatalf("non-admin gave admin: %d %s", x.Status, x.Raw)
		}
		must(t, a.do(t, "PUT", "/users/"+id, map[string]any{"username": u, "name": "Pengguna Uji", "role": r1, "extraRoles": []string{"admin"},
			"levelCode": "OPERATIONAL_UNIT", "companyCode": "C11", "operationalUnitCode": "C11-E1"}), 200)
		acc := must(t, newClient().login(t, u, "Tetap2026x"), 200).Obj["access"].(map[string]any)
		if acc["full"] != true || !slices.Contains(toStrings(acc["roles"]), "admin") {
			t.Fatalf("extra admin: %v", acc)
		}
		// Removing it again (an empty list) leaves only the primary role.
		r := must(t, a.do(t, "PUT", "/users/"+id, map[string]any{"username": u, "name": "Pengguna Uji", "role": r1, "extraRoles": []string{},
			"levelCode": "OPERATIONAL_UNIT", "companyCode": "C11", "operationalUnitCode": "C11-E1"}), 200)
		if len(r.Obj["extraRoles"].([]any)) != 0 {
			t.Fatalf("cleared %s", r.Raw)
		}
	})
}

//go:build e2e

// The person's place for other modules: the token carries the employee (emp) and the deepest unit of the organisation
// scope (ou); the company directory (GET /auth/directory) lists who can be chosen (a calendar delegate).
package e2e

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPersonPlace(t *testing.T) {
	a := admin(t)
	must(t, a.do(t, "POST", "/users", map[string]any{"username": "wulan", "employeeCode": "E009", "role": "viewer", "levelCode": "OPERATIONAL_UNIT",
		"companyCode": "C11", "operationalUnitCode": "C11-E1", "password": "Awal2026x"}), 201)
	c := newClient()
	must(t, c.login(t, "wulan", "Awal2026x"), 200)
	must(t, c.do(t, "POST", "/auth/password/change", map[string]any{"next": "Tetap2026x"}), 204)
	must(t, c.login(t, "wulan", "Tetap2026x"), 200)

	t.Run("PP01 the token places the person: their employee and their scope's deepest unit", func(t *testing.T) {
		claims := tokenClaims(t, c.token)
		if claims["emp"] != "01a1f100-0000-7000-8000-000000000009" || claims["ou"] != "C11-E1" {
			t.Errorf("claims %v", claims)
		}
		// An account without an employee carries none.
		_, _ = newUser(t, a, "viewer")
		if x := tokenClaims(t, a.token); x["emp"] != nil {
			t.Errorf("admin emp %v", x["emp"])
		}
	})
	t.Run("PP02 every signed-in person reads the directory: identity ids, names, search", func(t *testing.T) {
		r := must(t, c.do(t, "GET", "/auth/directory?q=wulan", nil), 200)
		var list []any
		_ = json.Unmarshal(r.Raw, &list)
		if len(list) != 1 {
			t.Fatalf("directory %s", trunc(r.Raw))
		}
		p := list[0].(map[string]any)
		if p["name"] != "Wulan Kalender" || p["id"] != tokenClaims(t, c.token)["sub"] || p["employeeCode"] != "E009" {
			t.Errorf("person %v", p)
		}
		all := must(t, c.do(t, "GET", "/auth/directory", nil), 200)
		if !strings.Contains(string(all.Raw), "wulan") || !strings.Contains(string(all.Raw), "admin") {
			t.Errorf("all %s", trunc(all.Raw))
		}
		if x := c.do(t, "GET", "/auth/directory?q="+strings.Repeat("x", 61), nil); x.Status != 400 {
			t.Errorf("long query %d", x.Status)
		}
		if x := newClient().do(t, "GET", "/auth/directory", nil); x.Status != 401 {
			t.Errorf("signed out %d", x.Status)
		}
	})
}

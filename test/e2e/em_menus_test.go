//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"alir.local/auth-service/internal/auth"
)

// Employee Management, stage 0: the module's menus, the explicit menu em.private (full access leaves it out, decision
// E9) and the service token Employee Management uses in Portal Master.
func TestEmployeeManagementMenus(t *testing.T) {
	a := admin(t)

	t.Run("EMA01 the catalog: the module's real menus, the template's gone, em.private explicit, the two Portal Master masters", func(t *testing.T) {
		x := must(t, a.do(t, "GET", "/access/catalog", nil), 200)
		menus := map[string]map[string]any{}
		for _, m := range x.List {
			for _, it := range m["menus"].([]any) {
				menus[it.(map[string]any)["id"].(string)] = it.(map[string]any)
			}
		}
		for _, id := range []string{"em.employee", "em.private", "em.assignment", "em.correction", "em.request", "em.team", "em.report", "em.audit",
			"pm.workLocation", "pm.changeReason"} {
			if menus[id] == nil {
				t.Errorf("catalog lacks %s", id)
			}
		}
		for _, id := range []string{"em.structure", "em.mutation", "em.attendance"} {
			if menus[id] != nil {
				t.Errorf("catalog still has %s", id)
			}
		}
		if menus["em.private"]["explicit"] != true || menus["em.employee"]["explicit"] != nil {
			t.Errorf("explicit: %v / %v", menus["em.private"], menus["em.employee"])
		}
	})

	t.Run("EMA02 Admin: full access without em.private, in the access and in the token", func(t *testing.T) {
		c := newClient()
		res := must(t, c.login(t, "admin", adminPw), 200)
		acc := res.Obj["access"].(map[string]any)
		g := acc["grants"].(map[string]any)
		if acc["full"] != true || g["em.private"] != nil || g["em.employee"] == nil {
			t.Errorf("access %v", g["em.private"])
		}
		cl := tokenClaims(t, res.str("token"))
		if cl["full"] != true || cl["grants"] != nil {
			t.Errorf("claims %v", cl)
		}
		if p := must(t, a.do(t, "GET", "/roles/admin/permissions", nil), 200); p.Obj["grants"].(map[string]any)["em.private"] != nil {
			t.Errorf("admin role %v", p.Raw)
		}
	})

	t.Run("EMA03 an Admin given em.private by an additional role has it; the token lists it beside full access", func(t *testing.T) {
		code := must(t, a.do(t, "POST", "/roles", map[string]any{"name": "Data Pribadi Karyawan"}), 201).str("code")
		must(t, a.do(t, "PUT", "/roles/"+code+"/permissions", map[string]any{"grants": map[string]any{"em.private": []string{"read", "update"}}}), 200)
		u, id := newUser(t, a, "admin")
		must(t, a.do(t, "PUT", "/users/"+id, map[string]any{"username": u, "name": "Admin HR", "role": "admin", "extraRoles": []string{code},
			"levelCode": "OPERATIONAL_UNIT", "companyCode": "C11", "operationalUnitCode": "C11-E1"}), 200)
		c := newClient()
		res := must(t, c.login(t, u, "Tetap2026x"), 200)
		g := res.Obj["access"].(map[string]any)["grants"].(map[string]any)
		if fmt.Sprint(g["em.private"]) != "[read update]" || res.Obj["access"].(map[string]any)["full"] != true {
			t.Errorf("access %v", g["em.private"])
		}
		cl := tokenClaims(t, res.str("token"))
		cg, _ := cl["grants"].(map[string]any)
		if cl["full"] != true || len(cg) != 1 || fmt.Sprint(cg["em.private"]) != "[read update]" {
			t.Errorf("claims %v", cl)
		}
	})

	t.Run("EMA04 the built-in Analyst reads employees and reports, not personal data", func(t *testing.T) {
		u, _ := newUser(t, a, "analyst")
		c := newClient()
		g := must(t, c.login(t, u, "Tetap2026x"), 200).Obj["access"].(map[string]any)["grants"].(map[string]any)
		if fmt.Sprint(g["em.employee"]) != "[read export]" || fmt.Sprint(g["em.report"]) != "[read export]" || g["em.private"] != nil || g["em.audit"] != nil {
			t.Errorf("analyst %v %v %v", g["em.employee"], g["em.report"], g["em.private"])
		}
	})
}

// serviceToken asks for a service token as a service would (no user session).
func serviceToken(t testing.TB, secret string, body map[string]any) resp {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", server.URL+"/internal/service-token", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("X-Service-Secret", secret)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := resp{Status: res.StatusCode, Raw: raw}
	_ = json.Unmarshal(raw, &out.Obj)
	return out
}

func TestServiceToken(t *testing.T) {
	t.Run("ST01 refused: no secret, a wrong one, an unknown service (one answer for all)", func(t *testing.T) {
		for _, c := range []struct {
			secret  string
			service string
		}{{"", "em"}, {"salah", "em"}, {testServiceSecret, "payroll"}, {testServiceSecret + "x", "em"}} {
			r := serviceToken(t, c.secret, map[string]any{"service": c.service, "tenantId": auth.DefaultTenantID})
			if r.Status != 401 || r.str("code") != "SERVICE_UNAUTHORIZED" {
				t.Errorf("%q/%s: %d %s", c.secret, c.service, r.Status, r.Raw)
			}
		}
	})
	t.Run("ST02 the company: required, known, active", func(t *testing.T) {
		if r := serviceToken(t, testServiceSecret, map[string]any{"service": "em"}); r.Status != 422 || r.problem("tenantId") == "" {
			t.Errorf("missing: %d %s", r.Status, r.Raw)
		}
		if r := serviceToken(t, testServiceSecret, map[string]any{"service": "em", "tenantId": "00000000-0000-7000-8000-00000000ffff"}); r.Status != 404 {
			t.Errorf("unknown: %d %s", r.Status, r.Raw)
		}
	})
	t.Run("ST03 a token of Employee Management in one company: its subject, only its grants, five minutes", func(t *testing.T) {
		r := must(t, serviceToken(t, testServiceSecret, map[string]any{"service": "em", "tenantId": auth.DefaultTenantID}), 200)
		cl := tokenClaims(t, r.str("accessToken"))
		g, _ := cl["grants"].(map[string]any)
		if cl["sub"] != "00000000-0000-7000-8000-000000000e01" || cl["username"] != "svc-em" || cl["tid"] != auth.DefaultTenantID || cl["full"] != nil ||
			r.Obj["expiresIn"] != 300.0 || cl["exp"].(float64)-cl["iat"].(float64) != 300 {
			t.Errorf("claims %v", cl)
		}
		if fmt.Sprint(g["pm.employee"]) != "[read create update delete]" || fmt.Sprint(g["pm.position"]) != "[read update]" || g["em.private"] != nil ||
			g["auth.users"] != nil {
			t.Errorf("grants %v", g)
		}
		keys := make([]string, 0, len(g))
		for k := range g {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if !slices.ContainsFunc(keys, func(k string) bool { return strings.HasPrefix(k, "pm.") }) {
			t.Errorf("keys %v", keys)
		}
	})
}

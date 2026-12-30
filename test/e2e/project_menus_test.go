//go:build e2e

package e2e

import (
	"fmt"
	"testing"

	"alir.local/auth-service/internal/auth"
)

// Project Management, Tahap 0: the module's menus, what the built-in roles hold (decisions P1 and P2) and the service
// account of ALIR_PROJECT_SERVICE.
func TestProjectMenus(t *testing.T) {
	a := admin(t)

	t.Run("PJA01 the catalog: the module with its three menus, the three Portal Master masters", func(t *testing.T) {
		x := must(t, a.do(t, "GET", "/access/catalog", nil), 200)
		in := map[string]string{}
		for _, m := range x.List {
			for _, it := range m["menus"].([]any) {
				in[it.(map[string]any)["id"].(string)] = m["id"].(string)
			}
		}
		for id, module := range map[string]string{"project.work": "project", "project.portfolio": "project", "project.admin": "project",
			"pm.projectType": "portal-master", "pm.projectStatus": "portal-master", "pm.projectTemplate": "portal-master"} {
			if in[id] != module {
				t.Errorf("%s is in %q, want %q", id, in[id], module)
			}
		}
	})

	t.Run("PJA02 Analyst, Publisher and Viewer open the module and do not make projects, nor see the portfolio", func(t *testing.T) {
		for role, masters := range map[string]string{"analyst": "[read export]", "publisher": "[read export]", "viewer": "[read]"} {
			u, _ := newUser(t, a, role)
			g := must(t, newClient().login(t, u, "Tetap2026x"), 200).Obj["access"].(map[string]any)["grants"].(map[string]any)
			if fmt.Sprint(g["project.work"]) != "[read]" || g["project.portfolio"] != nil || g["project.admin"] != nil || fmt.Sprint(g["pm.projectTemplate"]) != masters {
				t.Errorf("%s: work %v, portfolio %v, admin %v, templates %v", role, g["project.work"], g["project.portfolio"], g["project.admin"], g["pm.projectTemplate"])
			}
		}
	})

	t.Run("PJA03 a role is given the right to make projects; an action the menu does not have is refused", func(t *testing.T) {
		code := must(t, a.do(t, "POST", "/roles", map[string]any{"name": "Pembuat Proyek"}), 201).str("code")
		must(t, a.do(t, "PUT", "/roles/"+code+"/permissions", map[string]any{"grants": map[string]any{"project.work": []string{"read", "create"}}}), 200)
		if r := a.do(t, "PUT", "/roles/"+code+"/permissions", map[string]any{"grants": map[string]any{"project.work": []string{"read", "delete"}}}); r.Status != 422 {
			t.Errorf("unknown action: %d %s", r.Status, r.Raw)
		}
	})

	t.Run("PJA04 the service token of Project Management: its subject and only its grants; another service's secret is refused", func(t *testing.T) {
		ask := map[string]any{"service": "project", "tenantId": auth.DefaultTenantID}
		if r := serviceToken(t, testServiceSecret, ask); r.Status != 401 {
			t.Errorf("another secret: %d %s", r.Status, r.Raw)
		}
		cl := tokenClaims(t, must(t, serviceToken(t, testProjectSecret, ask), 200).str("accessToken"))
		g, _ := cl["grants"].(map[string]any)
		if cl["sub"] != "00000000-0000-7000-8000-000000000e0b" || cl["username"] != "svc-project" || cl["tid"] != auth.DefaultTenantID || cl["full"] != nil {
			t.Errorf("claims %v", cl)
		}
		for _, menu := range []string{"pm.projectType", "pm.projectStatus", "pm.projectTemplate", "pm.employee", "pm.orgUnit", "pm.workCalendar", "pm.holiday"} {
			if fmt.Sprint(g[menu]) != "[read]" {
				t.Errorf("%s: %v", menu, g[menu])
			}
		}
		if len(g) != 9 || fmt.Sprint(g["notify.send"]) != "[create]" || fmt.Sprint(g["ticket.work"]) != "[create]" {
			t.Errorf("grants %v", g)
		}
	})
}

//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"testing"
)

// Phone Extension in the catalog: the module's menus, its Portal Master masters, and what the built-in roles get.
func TestPhoneMenus(t *testing.T) {
	a := admin(t)
	t.Run("PM01 the catalog has the module and the masters", func(t *testing.T) {
		x := must(t, a.do(t, "GET", "/access/catalog", nil), 200)
		menus := map[string]bool{}
		actions := map[string]string{}
		for _, m := range x.List {
			for _, it := range m["menus"].([]any) {
				menus[it.(map[string]any)["id"].(string)] = true
				actions[it.(map[string]any)["id"].(string)] = fmt.Sprint(it.(map[string]any)["actions"])
			}
		}
		// Sensitive changes (Tahap 3, decision P11) are approved on these two menus.
		for _, id := range []string{"pm.serviceContact", "pm.directoryException"} {
			if !strings.Contains(actions[id], "approve") {
				t.Errorf("%s has no approve: %s", id, actions[id])
			}
		}
		for _, id := range []string{"phone.directory", "phone.request", "phone.unit", "phone.report", "pm.phoneSystem", "pm.phoneExtension",
			"pm.serviceContact", "pm.directoryException", "pm.unitAlias"} {
			if !menus[id] {
				t.Errorf("catalog lacks %s", id)
			}
		}
	})
	t.Run("PM02 a viewer looks numbers up and reports a wrong one; reads the masters but not who is hidden", func(t *testing.T) {
		u, _ := newUser(t, a, "viewer")
		c := newClient()
		g := must(t, c.login(t, u, "Tetap2026x"), 200).Obj["access"].(map[string]any)["grants"].(map[string]any)
		if fmt.Sprint(g["phone.directory"]) != "[read]" || fmt.Sprint(g["phone.request"]) != "[read create]" || fmt.Sprint(g["pm.phoneExtension"]) != "[read]" ||
			g["pm.directoryException"] != nil || g["phone.unit"] != nil || g["phone.report"] != nil {
			t.Errorf("viewer grants %v", g)
		}
	})
}

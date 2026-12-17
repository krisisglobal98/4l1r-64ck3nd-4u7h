//go:build e2e

// The modules a company uses: the platform administrator sets them; the company's Admin then opens only those (and
// Authentication, always kept); null opens every module again. Positive, negative.
package e2e

import (
	"slices"
	"testing"
)

func TestTenantModules(t *testing.T) {
	a := admin(t)
	betaAdmin(t)
	put := func(mods any) resp {
		r := must(t, a.do(t, "GET", "/platform/tenants", nil), 200)
		for _, m := range r.List {
			if m["code"] == "beta" {
				return a.do(t, "PUT", "/platform/tenants/"+m["id"].(string), map[string]any{"name": m["name"], "description": m["description"], "active": true,
					"version": m["version"], "modules": mods})
			}
		}
		t.Fatal("beta not listed")
		return resp{}
	}
	access := func() resp {
		c := newClient()
		must(t, c.loginIn(t, "admin@beta.test", "BetaTetap2026", "beta"), 200)
		return must(t, c.do(t, "GET", "/auth/me/access", nil), 200)
	}
	strs := func(x any) []string {
		var out []string
		xs, _ := x.([]any)
		for _, v := range xs {
			out = append(out, v.(string))
		}
		return out
	}

	t.Run("TM01 a company limited to Freight Forwarding and Portal Master: its Admin opens those and Authentication only", func(t *testing.T) {
		r := must(t, put([]any{"portal-master", "freight-forwarding"}), 200)
		if got := strs(r.Obj["modules"]); !slices.Equal(got, []string{"authentication", "portal-master", "freight-forwarding"}) {
			t.Fatalf("modules kept %v", got)
		}
		x := access()
		if got := strs(x.Obj["modules"]); !slices.Equal(got, []string{"authentication", "portal-master", "freight-forwarding"}) || x.Obj["full"] != true {
			t.Errorf("access modules %v full %v", got, x.Obj["full"])
		}
		if !slices.Equal(strs(x.Obj["tenantModules"]), []string{"authentication", "portal-master", "freight-forwarding"}) {
			t.Errorf("tenantModules %v", x.Obj["tenantModules"])
		}
		g, _ := x.Obj["grants"].(map[string]any)
		if g["em.employee"] != nil || g["mr.booking"] != nil {
			t.Errorf("grants of a closed module kept: em %v mr %v", g["em.employee"], g["mr.booking"])
		}
	})

	t.Run("TM02 null opens every module again", func(t *testing.T) {
		must(t, put(nil), 200)
		x := access()
		if len(strs(x.Obj["modules"])) < 5 || x.Obj["tenantModules"] != nil {
			t.Errorf("modules %v tenantModules %v", x.Obj["modules"], x.Obj["tenantModules"])
		}
	})

	t.Run("TN08 an unknown module is refused", func(t *testing.T) {
		r := put([]any{"freight-forwarding", "not-a-module"})
		if !want(t, r, 422) || r.problem("modules") == "" {
			t.Errorf("%v", r.Obj)
		}
	})
}

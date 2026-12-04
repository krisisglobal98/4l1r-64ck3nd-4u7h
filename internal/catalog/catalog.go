// Package catalog is the permission catalog of ALIR (modules → menus → actions) and the default grants of the
// built-in roles, exported from the frontend (src/services/roles/permissions.ts) so both use the same ids.
// Regenerate catalog.json when the frontend catalog changes.
package catalog

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
)

type Menu struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Actions     []string `json:"actions"`
	// Explicit: full access (the Admin role) does not include the menu; a role must grant it (e.g. em.private, the
	// personal and sensitive data of employees, decision E9 of Employee Management).
	Explicit bool `json:"explicit,omitempty"`
}

type Module struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Menus []Menu `json:"menus"`
}

// Grants are the granted actions per menu id.
type Grants map[string][]string

//go:embed catalog.json
var raw []byte

var data struct {
	Catalog []Module `json:"catalog"`
	Roles   []struct {
		Code   string `json:"code"`
		Grants Grants `json:"grants"`
	} `json:"roles"`
}

var menus = map[string]Menu{}
var moduleOf = map[string]string{}

func init() {
	if err := json.Unmarshal(raw, &data); err != nil {
		panic(fmt.Sprintf("catalog.json: %v", err))
	}
	for _, m := range data.Catalog {
		for _, x := range m.Menus {
			menus[x.ID], moduleOf[x.ID] = x, m.ID
		}
	}
}

func Modules() []Module { return data.Catalog }

// Full is every action of every menu but the explicit ones: the built-in Admin.
func Full() Grants {
	g := Grants{}
	for id, m := range menus {
		if !m.Explicit {
			g[id] = slices.Clone(m.Actions)
		}
	}
	return g
}

// IsExplicit says whether full access leaves the menu out (a role must grant it).
func IsExplicit(menu string) bool { return menus[menu].Explicit }

// ExplicitOnly keeps the grants of g on explicit menus (what a full-access token still carries as a list); nil when
// there are none.
func ExplicitOnly(g Grants) Grants {
	var out Grants
	for id, a := range g {
		if IsExplicit(id) && len(a) > 0 {
			if out == nil {
				out = Grants{}
			}
			out[id] = slices.Clone(a)
		}
	}
	return out
}

// Default are the grants a built-in role starts with (none for the others).
func Default(role string) Grants {
	for _, r := range data.Roles {
		if r.Code == role {
			return r.Grants
		}
	}
	return Grants{}
}

// Check keeps the actions the catalog has and orders them; it refuses an unknown menu or action, and any action
// without read on that menu (read opens the menu).
func Check(g Grants) (Grants, error) {
	out := Grants{}
	for menu, actions := range g {
		m, ok := menus[menu]
		if !ok {
			return nil, fmt.Errorf("Menu %s tidak dikenal.", menu)
		}
		if len(actions) == 0 {
			continue
		}
		set := map[string]bool{}
		for _, a := range actions {
			if !slices.Contains(m.Actions, a) {
				return nil, fmt.Errorf("Aksi %s tidak tersedia di menu %s.", a, m.Name)
			}
			set[a] = true
		}
		if !set["read"] {
			return nil, fmt.Errorf("Menu %s: aksi lain butuh hak Lihat.", m.Name)
		}
		var ordered []string
		for _, a := range m.Actions {
			if set[a] {
				ordered = append(ordered, a)
			}
		}
		out[menu] = ordered
	}
	return out, nil
}

// ModuleOf is the module of a menu.
func ModuleOf(menu string) string { return moduleOf[menu] }

// ModuleIDs are the ids of every module, in catalog order.
func ModuleIDs() []string {
	var ids []string
	for _, m := range data.Catalog {
		ids = append(ids, m.ID)
	}
	return ids
}

// Known says whether a module id exists.
func Known(module string) bool { return slices.Contains(ModuleIDs(), module) }

// Sorted menu ids of g (stable answers).
func (g Grants) Menus() []string {
	ids := make([]string, 0, len(g))
	for id := range g {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Order puts the actions of a menu in the catalog's order (unknown actions last, as given).
func Order(menu string, actions []string) []string {
	m, ok := menus[menu]
	if !ok {
		return actions
	}
	out := make([]string, 0, len(actions))
	for _, a := range m.Actions {
		if slices.Contains(actions, a) {
			out = append(out, a)
		}
	}
	for _, a := range actions {
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

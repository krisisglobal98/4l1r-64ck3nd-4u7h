package auth

import (
	"strings"
	"testing"

	"alir.local/auth-service/internal/catalog"
)

// Every Portal Master grant of a service account must name a menu and an action of the catalog: a wrong name (e.g.
// pm.chargeCode for pm.charge) only shows as a 403 at run time in the other service. Menus a service owns for service
// calls only (notify.send, acct.event, …) are not in the catalog on purpose.
func TestServiceAccountGrantsAreInTheCatalog(t *testing.T) {
	known := map[string]map[string]bool{}
	for _, m := range catalog.Modules() {
		for _, menu := range m.Menus {
			known[menu.ID] = map[string]bool{}
			for _, a := range menu.Actions {
				known[menu.ID][a] = true
			}
		}
	}
	for svc, acc := range ServiceAccounts {
		for menu, actions := range acc.Grants {
			if !strings.HasPrefix(menu, "pm.") {
				continue
			}
			if known[menu] == nil {
				t.Errorf("%s: menu %s is not in the catalog", svc, menu)
				continue
			}
			for _, a := range actions {
				if !known[menu][a] {
					t.Errorf("%s: menu %s has no action %s", svc, menu, a)
				}
			}
		}
	}
}

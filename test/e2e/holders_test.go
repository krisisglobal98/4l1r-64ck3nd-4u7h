//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"alir.local/auth-service/internal/auth"
)

func holders(t testing.TB, secret string, body map[string]any) resp {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", server.URL+"/internal/holders", bytes.NewReader(b))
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
	if len(raw) > 0 && raw[0] == '[' {
		_ = json.Unmarshal(raw, &out.List)
	} else {
		_ = json.Unmarshal(raw, &out.Obj)
	}
	return out
}

func TestHolders(t *testing.T) {
	a := admin(t)
	const manager, viewer = "01a1f100-0000-7000-8000-000000000010", "01a1f100-0000-7000-8000-000000000011" // E010, E011
	user := func(username, employee, role string) {
		must(t, a.do(t, "POST", "/users", map[string]any{"username": username, "name": "Pengguna Uji", "employeeCode": employee, "role": role,
			"levelCode": "OPERATIONAL_UNIT", "companyCode": "C11", "operationalUnitCode": "C11-E1", "password": "Awal2026x"}), 201)
	}
	user("holder.admin", "E010", "admin")
	user("holder.viewer", "E011", "viewer")
	ask := map[string]any{"service": "ticketsupport", "tenantId": auth.DefaultTenantID, "menu": "ticket.report", "action": "read",
		"employees": []string{manager, viewer}}
	t.Run("KH01 only the services that may ask, each with its own secret", func(t *testing.T) {
		for _, c := range []struct{ secret, service string }{{"", "ticketsupport"}, {"salah", "ticketsupport"}, {testKnowledgeSecret, "knowledge"},
			{testTicketSecret, "knowledge"}, {testTicketSecret, "project"}, {testProjectSecret, "ticketsupport"}} {
			body := map[string]any{}
			for k, v := range ask {
				body[k] = v
			}
			body["service"] = c.service
			if r := holders(t, c.secret, body); r.Status != 401 {
				t.Errorf("%s: %d %s", c.service, r.Status, r.Raw)
			}
		}
	})
	t.Run("KH02 the employees whose access allows the right", func(t *testing.T) {
		r := holders(t, testTicketSecret, ask)
		if r.Status != 200 || len(r.List) != 1 || r.List[0]["employeeId"] != manager || r.List[0]["id"] == "" {
			t.Fatalf("%d %s", r.Status, trunc(r.Raw))
		}
	})
	t.Run("KH03 the right must be in the catalog, the company and the employees ids", func(t *testing.T) {
		for name, change := range map[string]map[string]any{"menu": {"menu": "ticket.nothing"}, "action": {"action": "delete"},
			"tenant": {"tenantId": "abc"}, "employees": {"employees": []string{}}, "bad employee": {"employees": []string{"E010"}}} {
			body := map[string]any{}
			for k, v := range ask {
				body[k] = v
			}
			for k, v := range change {
				body[k] = v
			}
			if r := holders(t, testTicketSecret, body); r.Status != 422 {
				t.Errorf("%s: %d %s", name, r.Status, trunc(r.Raw))
			}
		}
	})
	t.Run("KH04 Project Management asks who can work in a project, and who administers", func(t *testing.T) {
		for menu, want := range map[string]int{"project.work": 2, "project.admin": 1} { // every built-in role works in projects; the Admin alone administers
			r := holders(t, testProjectSecret, map[string]any{"service": "project", "tenantId": auth.DefaultTenantID, "menu": menu, "action": "read",
				"employees": []string{manager, viewer}})
			if r.Status != 200 || len(r.List) != want {
				t.Errorf("%s: %d %s", menu, r.Status, trunc(r.Raw))
			}
		}
	})
	t.Run("KH05 Absensi asks who closes periods, to tell them of employees who stay away", func(t *testing.T) {
		r := holders(t, testAttendanceSecret, map[string]any{"service": "attendance", "tenantId": auth.DefaultTenantID, "menu": "attendance.period", "action": "update",
			"employees": []string{manager, viewer}})
		if r.Status != 200 || len(r.List) != 1 || r.List[0]["employeeId"] != manager {
			t.Fatalf("%d %s", r.Status, trunc(r.Raw))
		}
	})
}

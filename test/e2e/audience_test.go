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

func audience(t testing.TB, secret string, body map[string]any) resp {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", server.URL+"/internal/audience", bytes.NewReader(b))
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

func TestAudience(t *testing.T) {
	a := admin(t)
	_, member := newUser(t, a, "viewer")
	id := must(t, a.do(t, "GET", "/users/"+member, nil), 200).str("identityId")
	t.Run("KA01 only e-Knowledge with its secret; a person's token or another service is refused", func(t *testing.T) {
		for _, c := range []struct{ secret, service string }{{"", "knowledge"}, {"salah", "knowledge"}, {testServiceSecret, "em"}, {testKnowledgeSecret, "em"}} {
			if r := audience(t, c.secret, map[string]any{"service": c.service, "all": true}); r.Status != 401 {
				t.Errorf("%s: %d %s", c.service, r.Status, r.Raw)
			}
		}
	})
	t.Run("KA02 the people of a company with their roles in lower case; kept to roles when named", func(t *testing.T) {
		r := audience(t, testKnowledgeSecret, map[string]any{"service": "knowledge", "tenants": []string{auth.DefaultTenantID}})
		if r.Status != 200 || len(r.List) != 1 || r.List[0]["tenantId"] != auth.DefaultTenantID {
			t.Fatalf("%d %s", r.Status, trunc(r.Raw))
		}
		found := false
		for _, u := range r.List[0]["users"].([]any) {
			m := u.(map[string]any)
			if m["id"] == id {
				found = true
				if rs := m["roles"].([]any); len(rs) != 1 || rs[0] != "viewer" {
					t.Errorf("roles %v", rs)
				}
			}
		}
		if !found {
			t.Errorf("new user missing")
		}
		r = audience(t, testKnowledgeSecret, map[string]any{"service": "knowledge", "all": true, "roles": []string{"VIEWER"}})
		for _, ta := range r.List {
			for _, u := range ta["users"].([]any) {
				if rs := u.(map[string]any)["roles"].([]any); rs[0] != "viewer" {
					t.Errorf("role filter %v", rs)
				}
			}
		}
	})
	t.Run("KA03 the companies are required and must be ids", func(t *testing.T) {
		if r := audience(t, testKnowledgeSecret, map[string]any{"service": "knowledge"}); r.Status != 422 {
			t.Errorf("none %d", r.Status)
		}
		if r := audience(t, testKnowledgeSecret, map[string]any{"service": "knowledge", "tenants": []string{"abc"}}); r.Status != 422 {
			t.Errorf("bad %d", r.Status)
		}
	})
}

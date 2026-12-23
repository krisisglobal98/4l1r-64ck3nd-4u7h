package auth

import (
	"context"
	"crypto/subtle"
	"strings"

	"alir.local/auth-service/internal/platform/apperr"
	"alir.local/auth-service/internal/platform/record"
)

// AudienceReaders are the services that may list the people of companies (POST /internal/audience): e-Knowledge,
// to tell the readers of a guide it shows them.
var AudienceReaders = map[string]bool{"knowledge": true}

// MaxAudienceTenants is how many companies one call may name.
const MaxAudienceTenants = 500

// AudienceUser is a person who can sign in to a company: their identity, name and role codes (lower case).
type AudienceUser struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Roles []string `json:"roles"`
}

// TenantAudience is the people of one company.
type TenantAudience struct {
	TenantID string         `json:"tenantId"`
	Users    []AudienceUser `json:"users"`
}

// Audience lists the active people of the active companies named (tenants, or every company with all), kept to those
// holding one of roles when roles is not empty. The caller is a service (X-Service-Secret), never a person.
func (s *Service) Audience(ctx context.Context, secret string, body record.Values) ([]TenantAudience, error) {
	name, _ := body["service"].(string)
	want, configured := s.Cfg.ServiceSecrets[name]
	if subtle.ConstantTimeCompare([]byte(secret), []byte(want)) != 1 || !configured || secret == "" || !AudienceReaders[name] {
		return nil, errServiceSecret
	}
	var p record.Problems
	all, _ := body["all"].(bool)
	tenants := record.Codes(body, "tenants", "Perusahaan", &p)
	for _, t := range tenants {
		if !uuidLike.MatchString(t) {
			p.Add("tenants", "Perusahaan berupa id (UUID).")
			break
		}
	}
	if !all && len(tenants) == 0 && !p.Has("tenants") {
		p.Add("tenants", "Sebutkan perusahaannya, atau all.")
	}
	if len(tenants) > MaxAudienceTenants {
		p.Add("tenants", "Terlalu banyak perusahaan dalam satu permintaan.")
	}
	var roles []string
	for _, r := range record.Codes(body, "roles", "Peran", &p) {
		roles = append(roles, strings.ToLower(r))
	}
	if len(p) > 0 {
		return nil, apperr.Validation(p)
	}
	q := `SELECT u.tenant_id::text, u.identity_id::text, u.name,
		array_remove(array_prepend(lower(r.code), coalesce((SELECT array_agg(lower(x.code)) FROM auth.membership_role mr JOIN auth.role x ON x.id = mr.role_id
			WHERE mr.membership_id = u.id AND x.is_active AND NOT x.is_deleted), '{}')), NULL)
		FROM auth.membership u JOIN auth.identity i ON i.id = u.identity_id JOIN auth.tenant t ON t.id = u.tenant_id JOIN auth.role r ON r.id = u.role_id
		WHERE u.is_active AND NOT u.is_deleted AND i.is_active AND NOT i.is_deleted AND t.is_active AND NOT t.is_deleted
			AND ($1 OR u.tenant_id::text = ANY($2))
		ORDER BY u.tenant_id, lower(u.name)`
	rows, err := s.DB.Q(ctx).Query(ctx, q, all, tenants)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TenantAudience{}
	for rows.Next() {
		var tid string
		var u AudienceUser
		if err := rows.Scan(&tid, &u.ID, &u.Name, &u.Roles); err != nil {
			return nil, err
		}
		if len(roles) > 0 && !overlaps(u.Roles, roles) {
			continue
		}
		if n := len(out); n == 0 || out[n-1].TenantID != tid {
			out = append(out, TenantAudience{TenantID: tid, Users: []AudienceUser{}})
		}
		out[len(out)-1].Users = append(out[len(out)-1].Users, u)
	}
	return out, rows.Err()
}

func overlaps(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

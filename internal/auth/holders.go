package auth

import (
	"context"
	"crypto/subtle"
	"slices"
	"strings"

	"alir.local/auth-service/internal/catalog"
	"alir.local/auth-service/internal/platform/apperr"
	"alir.local/auth-service/internal/platform/record"
)

// HolderReaders are the services that may ask who holds a right in a company (POST /internal/holders): Ticket
// Support, to escalate a late ticket to the service managers of its team (holders of ticket.report); Project
// Management, to know which Karyawan have an account that can work in a project (holders of project.work, P5);
// Absensi, to tell HR of employees who stay away (holders of attendance.period).
var HolderReaders = map[string]bool{"ticketsupport": true, "project": true, "attendance": true}

// MaxHolderEmployees is how many employees one call may name.
const MaxHolderEmployees = 500

// Holder is a member whose access allows the asked right.
type Holder struct {
	ID         string  `json:"id"` // the identity
	EmployeeID *string `json:"employeeId"`
	Name       string  `json:"name"`
}

// Holders lists the active members of an active company, among the employees (Karyawan ids) named, whose effective
// access — the one their session would carry, the company's modules and the unit's modules applied — allows action on
// menu. The caller is a service (X-Service-Secret), never a person.
func (s *Service) Holders(ctx context.Context, secret string, body record.Values) ([]Holder, error) {
	name, _ := body["service"].(string)
	want, configured := s.Cfg.ServiceSecrets[name]
	if subtle.ConstantTimeCompare([]byte(secret), []byte(want)) != 1 || !configured || secret == "" || !HolderReaders[name] {
		return nil, errServiceSecret
	}
	var p record.Problems
	tid, _ := body["tenantId"].(string)
	if !uuidLike.MatchString(tid) {
		p.Add("tenantId", "Perusahaan berupa id (UUID).")
	}
	menu, _ := body["menu"].(string)
	action, _ := body["action"].(string)
	menu, action = strings.TrimSpace(menu), strings.TrimSpace(action)
	if _, err := catalog.Check(catalog.Grants{menu: {"read", action}}); menu == "" || action == "" || err != nil {
		p.Add("menu", "Menu dan aksi harus ada di katalog hak akses.")
	}
	employees := record.Codes(body, "employees", "Karyawan", &p)
	for _, e := range employees {
		if !uuidLike.MatchString(e) {
			p.Add("employees", "Karyawan berupa id (UUID).")
			break
		}
	}
	if len(employees) == 0 && !p.Has("employees") {
		p.Add("employees", "Sebutkan karyawannya.")
	}
	if len(employees) > MaxHolderEmployees {
		p.Add("employees", "Terlalu banyak karyawan dalam satu permintaan.")
	}
	if len(p) > 0 {
		return nil, apperr.Validation(p)
	}
	rows, err := s.DB.Q(ctx).Query(ctx, `SELECT `+userColumns+userFrom+` WHERE u.tenant_id = $1 AND u.employee_id::text = ANY($2)
		AND u.is_active AND NOT u.is_deleted AND i.is_active AND NOT i.is_deleted AND t.is_active AND NOT t.is_deleted ORDER BY lower(u.name)`, tid, employees)
	if err != nil {
		return nil, err
	}
	var members []*userRow
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		members = append(members, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []Holder{}
	for _, u := range members {
		acc, err := s.access(ctx, u)
		if err != nil {
			return nil, err
		}
		if slices.Contains(acc.Grants[menu], action) {
			out = append(out, Holder{ID: u.IdentityID, EmployeeID: u.EmployeeID, Name: u.Name})
		}
	}
	return out, nil
}

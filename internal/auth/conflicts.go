package auth

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"alir.local/auth-service/internal/catalog"
	"alir.local/auth-service/internal/platform/apperr"
	"alir.local/auth-service/internal/platform/record"
)

// Konflik Hak: pairs of menu actions one account must never hold together (segregation of duties, Accounting K13).

// DefaultConflicts are the pairs every company starts with (also seeded by migrations 000027 and 000028).
var DefaultConflicts = []struct{ Code, Name, Description, MenuA, ActionA, MenuB, ActionB string }{
	{"KH001", "Membuat dan menyetujui jurnal", "Pembuat jurnal tidak memegang hak menyetujui jurnal (maker-checker).", "acct.journal", "create", "acct.journal", "approve"},
	{"KH002", "Menyetujui jurnal dan membuka ulang periode", "Penyetuju jurnal tidak dapat membuka ulang periode yang sudah ditutup.", "acct.journal", "approve", "acct.period", "approve"},
	{"KH003", "Membuat dan menyetujui kas & bank", "Pembuat Kas Masuk, Kas Keluar, atau Transfer tidak memegang hak menyetujuinya.", "acct.cash", "create", "acct.cash", "approve"},
}

// GrantConflict is a pair.
type GrantConflict struct {
	ID          string     `json:"id"`
	Code        string     `json:"code"`
	Name        string     `json:"name"`
	Description *string    `json:"description"`
	MenuA       string     `json:"menuA"`
	ActionA     string     `json:"actionA"`
	MenuB       string     `json:"menuB"`
	ActionB     string     `json:"actionB"`
	Active      bool       `json:"active"`
	CreatedAt   time.Time  `json:"createdAt"`
	UpdatedAt   *time.Time `json:"updatedAt"`
	Version     int        `json:"version"`
	// Holders are accounts that hold both sides today (made before the pair existed): to be put right.
	Holders []string `json:"holders"`
}

const conflictCols = `id, code, name, description, menu_a, action_a, menu_b, action_b, is_active, created_at, updated_at, version`

func scanConflict(row pgx.Row) (GrantConflict, error) {
	var x GrantConflict
	err := row.Scan(&x.ID, &x.Code, &x.Name, &x.Description, &x.MenuA, &x.ActionA, &x.MenuB, &x.ActionB, &x.Active, &x.CreatedAt, &x.UpdatedAt, &x.Version)
	return x, err
}

// seedConflicts gives a company the default pairs it lacks.
func (s *Service) seedConflicts(ctx context.Context, tenantID string) error {
	for _, c := range DefaultConflicts {
		if _, err := s.DB.Q(ctx).Exec(ctx, `INSERT INTO auth.grant_conflict (tenant_id, code, name, description, menu_a, action_a, menu_b, action_b, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING`, tenantID, c.Code, c.Name, c.Description, c.MenuA, c.ActionA, c.MenuB, c.ActionB, SystemUserID); err != nil {
			return err
		}
	}
	return nil
}

// grantUnion is the SQL of every account's menu actions in a company, from its primary and additional roles (Admin
// left out: it holds everything and is not a user of transactions).
const grantUnion = `WITH g AS (
	SELECT m.id AS mid, m.username, rg.menu, unnest(rg.actions) AS action FROM auth.membership m JOIN auth.role r ON r.id = m.role_id
		JOIN auth.role_grant rg ON rg.role_id = m.role_id WHERE m.tenant_id = $1 AND NOT m.is_deleted AND r.code <> 'admin'
	UNION
	SELECT m.id, m.username, rg.menu, unnest(rg.actions) FROM auth.membership m JOIN auth.role r ON r.id = m.role_id
		JOIN auth.membership_role mr ON mr.membership_id = m.id JOIN auth.role_grant rg ON rg.role_id = mr.role_id
		WHERE m.tenant_id = $1 AND NOT m.is_deleted AND r.code <> 'admin')`

// conflictsOf lists "username: pair" for the accounts (ids; nil = all) that hold both sides of an active pair.
func (s *Service) conflictsOf(ctx context.Context, tenantID string, members []string, conflictID string) ([]string, error) {
	q := grantUnion + ` SELECT DISTINCT g1.username, c.name FROM auth.grant_conflict c
		JOIN g g1 ON g1.menu = c.menu_a AND g1.action = c.action_a JOIN g g2 ON g2.mid = g1.mid AND g2.menu = c.menu_b AND g2.action = c.action_b
		WHERE c.tenant_id = $1 AND c.is_active AND NOT c.is_deleted AND ($2::uuid[] IS NULL OR g1.mid = ANY($2)) AND ($3 = '' OR c.id::text = $3)
		ORDER BY 1, 2 LIMIT 20`
	var ids any
	if members != nil {
		ids = members
	}
	rows, err := s.DB.Q(ctx).Query(ctx, q, tenantID, ids, conflictID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var u, c string
		if err := rows.Scan(&u, &c); err != nil {
			return nil, err
		}
		out = append(out, u+": "+c)
	}
	return out, rows.Err()
}

// refuseConflicts is the refusal of a change that would give accounts both sides of a pair (K13: blocked).
func (s *Service) refuseConflicts(ctx context.Context, tenantID string, members []string) error {
	found, err := s.conflictsOf(ctx, tenantID, members, "")
	if err != nil || len(found) == 0 {
		return err
	}
	return apperr.Conflict("GRANT_CONFLICT", "Konflik hak (pemisahan tugas): "+strings.Join(found, "; ")+". Pisahkan hak itu ke peran untuk orang lain, atau ubah daftar Konflik Hak.")
}

// roleHolders are the accounts holding a role (primary or additional).
func (s *Service) roleHolders(ctx context.Context, roleID string) ([]string, error) {
	rows, err := s.DB.Q(ctx).Query(ctx, `SELECT id::text FROM auth.membership WHERE role_id = $1 AND NOT is_deleted
		UNION SELECT membership_id::text FROM auth.membership_role WHERE role_id = $1`, roleID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// roleItself reports a role whose own grants hold both sides of a pair.
func (s *Service) roleItself(ctx context.Context, tenantID string, g catalog.Grants) []string {
	rows, err := s.DB.Q(ctx).Query(ctx, `SELECT name, menu_a, action_a, menu_b, action_b FROM auth.grant_conflict WHERE tenant_id = $1 AND is_active AND NOT is_deleted`, tenantID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n, ma, aa, mb, ab string
		if rows.Scan(&n, &ma, &aa, &mb, &ab) == nil && has(g[ma], aa) && has(g[mb], ab) {
			out = append(out, n)
		}
	}
	return out
}

func has(list []string, a string) bool {
	for _, x := range list {
		if x == a {
			return true
		}
	}
	return false
}

// ListConflicts lists the company's pairs with the accounts that hold both sides today.
func (s *Service) ListConflicts(ctx context.Context) ([]GrantConflict, error) {
	me, err := Require(ctx, "auth.roles", "read")
	if err != nil {
		return nil, err
	}
	if err := s.seedConflicts(ctx, me.TenantID); err != nil {
		return nil, err
	}
	rows, err := s.DB.Q(ctx).Query(ctx, `SELECT `+conflictCols+` FROM auth.grant_conflict WHERE tenant_id = $1 AND NOT is_deleted ORDER BY code`, me.TenantID)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (GrantConflict, error) { return scanConflict(r) })
	if err != nil {
		return nil, err
	}
	for i := range list {
		h, err := s.conflictsOf(ctx, me.TenantID, nil, list[i].ID)
		if err != nil {
			return nil, err
		}
		list[i].Holders = []string{}
		for _, x := range h {
			u, _, _ := strings.Cut(x, ": ")
			list[i].Holders = append(list[i].Holders, u)
		}
	}
	if list == nil {
		list = []GrantConflict{}
	}
	return list, nil
}

var conflictCode = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$`)

// SaveConflict creates (id "") or changes a pair. A new active pair is refused while accounts hold both sides (they are
// put right first), so the list never describes a state that already breaks it unseen.
func (s *Service) SaveConflict(ctx context.Context, id string, b record.Values) (GrantConflict, error) {
	act := "create"
	if id != "" {
		act = "update"
	}
	me, err := Require(ctx, "auth.roles", act)
	if err != nil {
		return GrantConflict{}, err
	}
	var p []apperr.Problem
	str := func(k string) string { v, _ := b[k].(string); return strings.TrimSpace(v) }
	name, desc := str("name"), str("description")
	ma, aa, mb, ab := str("menuA"), str("actionA"), str("menuB"), str("actionB")
	if len([]rune(name)) < 3 || len(name) > 150 {
		p = append(p, apperr.Problem{Field: "name", Message: "Nama wajib diisi (3–150 karakter)."})
	}
	known := func(menu, action, field string) {
		if _, err := catalog.Check(catalog.Grants{menu: {"read", action}}); err != nil {
			p = append(p, apperr.Problem{Field: field, Message: fmt.Sprintf("Menu %s dengan aksi %s tidak ada di katalog.", menu, action)})
		}
	}
	known(ma, aa, "menuA")
	known(mb, ab, "menuB")
	if ma == mb && aa == ab {
		p = append(p, apperr.Problem{Field: "menuB", Message: "Kedua sisi tidak boleh hak yang sama."})
	}
	active := true
	if v, ok := b["active"].(bool); ok {
		active = v
	}
	if len(p) > 0 {
		return GrantConflict{}, apperr.Validation(p)
	}
	var out GrantConflict
	err = s.DB.InTx(ctx, func(ctx context.Context) error {
		if id == "" {
			code := str("code")
			if code == "" {
				var n int
				if err := s.DB.Q(ctx).QueryRow(ctx, `SELECT count(*) FROM auth.grant_conflict WHERE tenant_id = $1`, me.TenantID).Scan(&n); err != nil {
					return err
				}
				code = fmt.Sprintf("KH%03d", n+1)
			}
			if !conflictCode.MatchString(code) {
				return apperr.Validation([]apperr.Problem{{Field: "code", Message: "Kode berisi huruf, angka, garis bawah, atau tanda hubung."}})
			}
			if err := s.DB.Q(ctx).QueryRow(ctx, `INSERT INTO auth.grant_conflict (tenant_id, code, name, description, menu_a, action_a, menu_b, action_b, is_active, created_by)
				VALUES ($1, $2, $3, nullif($4, ''), $5, $6, $7, $8, $9, $10) RETURNING id`, me.TenantID, code, name, desc, ma, aa, mb, ab, active, me.UserID).Scan(&id); err != nil {
				if strings.Contains(err.Error(), "grant_conflict_pair_live") || strings.Contains(err.Error(), "grant_conflict_code") {
					return apperr.Conflict("DUPLICATE", "Pasangan hak atau kode ini sudah ada.")
				}
				return err
			}
		} else {
			tag, err := s.DB.Q(ctx).Exec(ctx, `UPDATE auth.grant_conflict SET name = $3, description = nullif($4, ''), menu_a = $5, action_a = $6, menu_b = $7, action_b = $8,
				is_active = $9, updated_at = now(), updated_by = $10, version = version + 1 WHERE tenant_id = $1 AND id::text = $2 AND NOT is_deleted`,
				me.TenantID, id, name, desc, ma, aa, mb, ab, active, me.UserID)
			if err != nil {
				if strings.Contains(err.Error(), "grant_conflict_pair_live") {
					return apperr.Conflict("DUPLICATE", "Pasangan hak ini sudah ada.")
				}
				return err
			}
			if tag.RowsAffected() == 0 {
				return apperr.NotFound()
			}
		}
		if active {
			h, err := s.conflictsOf(ctx, me.TenantID, nil, id)
			if err != nil {
				return err
			}
			if len(h) > 0 {
				return apperr.Conflict("GRANT_CONFLICT", "Akun berikut sudah memegang kedua hak: "+strings.Join(h, "; ")+". Rapikan perannya dulu, lalu aktifkan pasangan ini.")
			}
		}
		x, err := scanConflict(s.DB.Q(ctx).QueryRow(ctx, `SELECT `+conflictCols+` FROM auth.grant_conflict WHERE id = $1`, id))
		if err != nil {
			return err
		}
		x.Holders = []string{}
		out = x
		s.audit(ctx, requestOf(ctx), "access_changed", me, "", "Konflik hak "+x.Name+" disimpan")
		return nil
	})
	return out, err
}

// DeleteConflict removes a pair.
func (s *Service) DeleteConflict(ctx context.Context, id string) error {
	me, err := Require(ctx, "auth.roles", "delete")
	if err != nil {
		return err
	}
	tag, err := s.DB.Q(ctx).Exec(ctx, `UPDATE auth.grant_conflict SET is_deleted = true, deleted_at = now(), deleted_by = $3 WHERE tenant_id = $1 AND id::text = $2 AND NOT is_deleted`,
		me.TenantID, id, me.UserID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return apperr.NotFound()
	}
	s.audit(ctx, requestOf(ctx), "access_changed", me, "", "Konflik hak dihapus")
	return nil
}

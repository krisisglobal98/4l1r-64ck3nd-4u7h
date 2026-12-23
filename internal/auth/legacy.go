package auth

import (
	"context"
	"net/http"
	"strings"

	"alir.local/auth-service/internal/password"
	"alir.local/auth-service/internal/platform/apperr"
	"alir.local/auth-service/internal/platform/record"
)

const maxLegacyItems = 1000

// LegacyPasswords carries the passwords of the old application over to its people here
// (POST /users/legacy-passwords {items: [{username, salt, hash}]}, right auth.users update). salt and hash are
// the old ASP.NET Membership values (SHA-1, PasswordFormat 1), base64. A person signs in with the old password, is
// asked for an email (when none is on file) and a new password at once, and from then on has only the new one.
//
// Only a person who has not chosen a password here yet is changed (an account whose password is still the first or an
// administrator's temporary one), only in this company alone (a password is one per person, across companies), and
// never a single-sign-on or platform account. A person skipped is answered with the reason; nothing is overwritten.
func (s *Service) LegacyPasswords(ctx context.Context, r *http.Request, body record.Values) (map[string]any, error) {
	me, err := Require(ctx, "auth.users", "update")
	if err != nil {
		return nil, err
	}
	items, _ := body["items"].([]any)
	if len(items) == 0 || len(items) > maxLegacyItems {
		return nil, apperr.Validation([]apperr.Problem{{Field: "items", Message: "Kirim 1 sampai 1000 akun per permintaan."}})
	}
	type skip struct {
		Username string `json:"username"`
		Reason   string `json:"reason"`
	}
	skipped := []skip{}
	done := 0
	err = s.DB.InTx(ctx, func(ctx context.Context) error {
		done, skipped = 0, skipped[:0]
		for _, it := range items {
			m, _ := it.(map[string]any)
			username, _ := m["username"].(string)
			salt, _ := m["salt"].(string)
			hash, _ := m["hash"].(string)
			username = strings.ToLower(strings.TrimSpace(username))
			no := func(reason string) { skipped = append(skipped, skip{username, reason}) }
			stored, err := password.Legacy(salt, hash)
			if username == "" || err != nil {
				no("data tidak sah")
				continue
			}
			var mid string
			err = s.DB.Q(ctx).QueryRow(ctx, `SELECT id FROM auth.membership WHERE tenant_id = $1 AND username = $2 AND NOT is_deleted`, me.TenantID, username).Scan(&mid)
			if err != nil {
				no("tidak ada di perusahaan ini")
				continue
			}
			u, err := s.actorUser(ctx, me, mid, true)
			switch {
			case err != nil:
				no("tidak ada di perusahaan ini")
			case !u.Active || !u.IdentityActive:
				no("akun nonaktif")
			case u.PlatformAdmin:
				no("akun platform")
			case u.IdentityIssuer != nil:
				no("masuk lewat SSO")
			case u.MustChange == nil:
				no("sudah memilih password sendiri")
			default:
				if shared, err := s.sharedElsewhere(ctx, u); err != nil {
					return err
				} else if shared {
					no("juga anggota perusahaan lain")
					continue
				}
				if _, err := s.DB.Q(ctx).Exec(ctx, `UPDATE auth.identity SET password_hash = $2, must_change_password = 'first', password_changed_at = now(),
					failed_logins = 0, locked_until = NULL, updated_at = now(), updated_by = $3, version = version + 1 WHERE id = $1`,
					u.IdentityID, stored, me.UserID); err != nil {
					return err
				}
				if _, err := s.DB.Q(ctx).Exec(ctx, `UPDATE auth.session SET revoked_at = now() WHERE identity_id = $1 AND revoked_at IS NULL`, u.IdentityID); err != nil {
					return err
				}
				s.audit(ctx, r, "user_updated", me, u.Username, "Password awal dari aplikasi lama dipasang (wajib diganti saat masuk)")
				done++
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"imported": done, "skipped": skipped}, nil
}

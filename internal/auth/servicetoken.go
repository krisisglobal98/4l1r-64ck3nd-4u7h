package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"alir.local/auth-service/internal/catalog"
	"alir.local/auth-service/internal/platform/apperr"
	"alir.local/auth-service/internal/platform/record"
	"alir.local/auth-service/internal/token"
)

// ServiceAccount is an ALIR service that acts as itself in another service, for one company at a time: the subject
// the other service recognises it by, and the only grants it gets.
type ServiceAccount struct {
	Subject  string
	Username string
	Name     string
	Grants   catalog.Grants
}

// ServiceAccounts are the services that may ask for a token (each with its secret in AUTH_SERVICE_SECRETS).
//
// em, Employee Management (ALIR_EM_SERVICE): it alone changes Karyawan in Portal Master once a company keeps its
// employees there (Portal Master's EMPLOYEE_SOURCE = EM, decision E2), switches that parameter, and fills the holders of
// positions; it reads the organisation and the masters a Karyawan points to. Portal Master knows the subject as access.ServiceEM.
var ServiceAccounts = map[string]ServiceAccount{
	"em": {Subject: "00000000-0000-7000-8000-000000000e01", Username: "svc-em", Name: "Employee Management", Grants: catalog.Grants{
		"pm.employee": {"read", "create", "update", "delete"}, "pm.position": {"read", "update"},
		"pm.orgUnit": {"read"}, "pm.orgLevel": {"read"}, "pm.jabatan": {"read"}, "pm.grade": {"read"},
		"pm.employmentStatus": {"read"}, "pm.workLocation": {"read"}, "pm.changeReason": {"read"}, "pm.employeeDocumentType": {"read"}, "pm.building": {"read"},
		"pm.education": {"read"}, "pm.workShift": {"read"}, "pm.bank": {"read"}, "pm.city": {"read"},
		// EMPLOYEE_SOURCE: the switch a company makes once its employees are moved in (Employee Management, stage 1).
		"pm.systemParameter": {"read", "create", "update"},
	}},
}

// ServiceTokenTTL is how long a service token lasts (the service asks again when it runs out).
const ServiceTokenTTL = 5 * time.Minute

var errServiceSecret = &apperr.Error{Status: http.StatusUnauthorized, Code: "SERVICE_UNAUTHORIZED", Message: "Layanan tidak dikenal atau rahasianya salah."}

// ServiceTokenResult is the answer of POST /internal/service-token.
type ServiceTokenResult struct {
	AccessToken string `json:"accessToken"`
	TokenType   string `json:"tokenType"`
	ExpiresIn   int    `json:"expiresIn"`
}

// ServiceToken makes a token for service in the company tenantID, when secret is the service's.
//
//	POST /internal/service-token   header X-Service-Secret; body {service, tenantId}
func (s *Service) ServiceToken(ctx context.Context, secret string, body record.Values) (ServiceTokenResult, error) {
	name, _ := body["service"].(string)
	tid, _ := body["tenantId"].(string)
	acct, known := ServiceAccounts[name]
	want, configured := s.Cfg.ServiceSecrets[name]
	// Compare in constant time even for an unknown service (the answer must not tell which services exist).
	if subtle.ConstantTimeCompare([]byte(secret), []byte(want)) != 1 || !known || !configured || secret == "" {
		return ServiceTokenResult{}, errServiceSecret
	}
	if !uuidLike.MatchString(tid) {
		return ServiceTokenResult{}, apperr.Validation([]apperr.Problem{{Field: "tenantId", Message: "Perusahaan (tenantId) wajib diisi."}})
	}
	var active bool
	err := s.DB.Q(ctx).QueryRow(ctx, `SELECT is_active FROM auth.tenant WHERE id = $1 AND NOT is_deleted`, tid).Scan(&active)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ServiceTokenResult{}, apperr.NotFound()
	case err != nil:
		return ServiceTokenResult{}, err
	case !active:
		return ServiceTokenResult{}, &apperr.Error{Status: http.StatusForbidden, Code: "TENANT_INACTIVE", Message: "Perusahaan ini tidak aktif."}
	}
	now := s.now()
	jti, _ := newSecret()
	tok, err := s.Keys.Sign(token.Claims{ID: jti[:16], Issuer: s.Cfg.Issuer, Audience: token.Audience, Subject: acct.Subject, SessionID: "service",
		TenantID: tid, IssuedAt: now.Unix(), Expires: now.Add(ServiceTokenTTL).Unix(), Username: acct.Username, Name: acct.Name, Role: "system",
		Grants: acct.Grants})
	if err != nil {
		return ServiceTokenResult{}, err
	}
	return ServiceTokenResult{AccessToken: tok, TokenType: "Bearer", ExpiresIn: int(ServiceTokenTTL.Seconds())}, nil
}

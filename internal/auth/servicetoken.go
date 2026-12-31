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
// It also sends the status of change requests and documents to Employee Self Service (ess.feed).
var ServiceAccounts = map[string]ServiceAccount{
	"em": {Subject: "00000000-0000-7000-8000-000000000e01", Username: "svc-em", Name: "Employee Management", Grants: catalog.Grants{
		"pm.employee": {"read", "create", "update", "delete"}, "pm.position": {"read", "update"},
		"pm.orgUnit": {"read"}, "pm.orgLevel": {"read"}, "pm.jabatan": {"read"}, "pm.grade": {"read"},
		"pm.employmentStatus": {"read"}, "pm.workLocation": {"read"}, "pm.changeReason": {"read"}, "pm.employeeDocumentType": {"read"}, "pm.building": {"read"},
		"pm.education": {"read"}, "pm.workShift": {"read"}, "pm.bank": {"read"}, "pm.city": {"read"},
		// EMPLOYEE_SOURCE: the switch a company makes once its employees are moved in (Employee Management, stage 1).
		"pm.systemParameter": {"read", "create", "update"},
		// The status of employees' change requests and documents for Pengajuan Saya (Employee Self Service), and the
		// module's notifications to the central Notification module.
		"ess.feed": {"create"}, "notify.send": {"create"},
	}},
	// ess, Employee Self Service (ALIR_ESS_SERVICE): reads the catalog, the HR teams, Karyawan, the organisation, the
	// working days, the numbering and the delegations; the employees' placement from Employee Management (em.essLink, a
	// menu no role can hold); sends notifications through the central Notification module (notify.send).
	"ess": {Subject: "00000000-0000-7000-8000-000000000e02", Username: "svc-ess", Name: "Employee Self Service", Grants: catalog.Grants{
		"pm.employee": {"read"}, "pm.orgUnit": {"read"}, "pm.orgLevel": {"read"}, "pm.position": {"read"}, "pm.jabatan": {"read"},
		"pm.employmentStatus": {"read"}, "pm.workLocation": {"read"}, "pm.employeeDocumentType": {"read"},
		"pm.employeeServiceType": {"read"}, "pm.employeeServiceTeam": {"read"}, "pm.delegation": {"read"}, "pm.numbering": {"read"},
		"pm.holiday": {"read"}, "pm.workCalendar": {"read"},
		"em.essLink": {"read"}, "notify.send": {"create"},
	}},
	// notify, the central Notification module (ALIR_NOTIFY_SERVICE): reads Karyawan for the email address of a recipient.
	"notify": {Subject: "00000000-0000-7000-8000-000000000e03", Username: "svc-notify", Name: "Notifikasi", Grants: catalog.Grants{
		"pm.employee": {"read"},
	}},
	// calendar, mvisit and phone (Kalender Perusahaan, Buku Tamu, Phone Extension): relay their in-app notifications to
	// the central Notification module (addressed to users), nothing else.
	"calendar": {Subject: "00000000-0000-7000-8000-000000000e04", Username: "svc-calendar", Name: "Kalender Perusahaan", Grants: catalog.Grants{
		"notify.send": {"create"},
	}},
	"mvisit": {Subject: "00000000-0000-7000-8000-000000000e05", Username: "svc-mvisit", Name: "Buku Tamu", Grants: catalog.Grants{
		"notify.send": {"create"},
	}},
	"phone": {Subject: "00000000-0000-7000-8000-000000000e06", Username: "svc-phone", Name: "Phone Extension", Grants: catalog.Grants{
		"notify.send": {"create"},
	}},
	// acct, Accounting (ALIR_ACCOUNTING_SERVICE): reads the masters its books rest on (Bagan Akun, Badan Hukum, Tempat
	// Kegiatan Usaha, Dimensi, Penentuan Akun, Jenis Pajak, Rekening Bank, Kode Biaya, Kurs, Unit Organisasi), the number
	// patterns and parameters; marks a legal entity's books as open; asks the source modules for their completeness
	// summary (ff.accountingSummary, a menu no role can hold); sends notifications.
	"acct": {Subject: "00000000-0000-7000-8000-000000000e07", Username: "svc-acct", Name: "Accounting", Grants: catalog.Grants{
		"pm.account": {"read"}, "pm.legalEntity": {"read", "update"}, "pm.taxRegistration": {"read"}, "pm.dimension": {"read"},
		"pm.dimensionValue": {"read"}, "pm.accountDetermination": {"read"}, "pm.taxType": {"read"}, "pm.companyBankAccount": {"read"},
		"pm.charge": {"read"}, "pm.exchangeRate": {"read"}, "pm.currency": {"read"}, "pm.orgUnit": {"read"}, "pm.orgLevel": {"read"},
		"pm.numbering": {"read"}, "pm.systemParameter": {"read"}, "pm.businessPartner": {"read"}, "pm.bankStatementProfile": {"read"},
		"ff.accountingSummary": {"read"}, "notify.send": {"create"},
	}},
	// ff, Freight Forwarding (ALIR_FF_SERVICE): hands its final documents to Accounting as accounting events
	// (acct.event, a menu no role can hold), in the background where there is no caller.
	// knowledge, e-Knowledge (ALIR_KNOWLEDGE_SERVICE): tells readers of a new guide or a guide they must read
	// (notify.send); it learns who those readers are through POST /internal/audience (AudienceReaders).
	"knowledge": {Subject: "00000000-0000-7000-8000-000000000e09", Username: "svc-knowledge", Name: "e-Knowledge", Grants: catalog.Grants{
		"notify.send": {"create"},
	}},
	"ff": {Subject: "00000000-0000-7000-8000-000000000e08", Username: "svc-ff", Name: "Freight Forwarding", Grants: catalog.Grants{
		"acct.event": {"create"},
	}},
	// ticketsupport, Ticket Support (ALIR_TICKETSUPPORT_SERVICE): reads its masters (categories, priorities, teams,
	// resolution codes), Karyawan, the organisation, the working days, the number pattern and parameters; sends the
	// module's notifications through the central Notification module; reads the reporter's supervisor in Employee
	// Management, who approves a request (em.essLink), and sends the status of employees' tickets to their Pengajuan
	// Saya in ESS (ess.feed).
	"ticketsupport": {Subject: "00000000-0000-7000-8000-000000000e0a", Username: "svc-ticketsupport", Name: "Ticket Support", Grants: catalog.Grants{
		"pm.ticketCategory": {"read"}, "pm.ticketPriority": {"read"}, "pm.ticketTeam": {"read"}, "pm.ticketResolution": {"read"},
		"pm.employee": {"read"}, "pm.orgUnit": {"read"}, "pm.workLocation": {"read"}, "pm.workCalendar": {"read"}, "pm.holiday": {"read"},
		"pm.numbering": {"read"}, "pm.systemParameter": {"read"}, "notify.send": {"create"}, "em.essLink": {"read"}, "ess.feed": {"create"},
	}},
	// project, Project Management (ALIR_PROJECT_SERVICE): reads its masters (kinds, statuses, templates), Karyawan and the
	// organisation (members of a project), the working days (schedules); sends the module's notifications through the
	// central Notification module, and to Ticket Support where the work items made from its tickets stand (ticket.work, a
	// menu no role can hold).
	"project": {Subject: "00000000-0000-7000-8000-000000000e0b", Username: "svc-project", Name: "Project Management", Grants: catalog.Grants{
		"pm.projectType": {"read"}, "pm.projectStatus": {"read"}, "pm.projectTemplate": {"read"}, "pm.employee": {"read"}, "pm.orgUnit": {"read"},
		"pm.workCalendar": {"read"}, "pm.holiday": {"read"}, "notify.send": {"create"}, "ticket.work": {"create"},
	}},
	// attendance, Absensi (ALIR_ATTENDANCE_SERVICE): reads its masters (shifts, patterns, codes, leave types, overtime rules, attendance locations), Karyawan,
	// units, work locations (their time zone) and working days; reads placement and supervisors in Employee Management (em.essLink),
	// sends the status of requests to Pengajuan Saya in ESS (ess.feed) and notifications through the Notification module.
	"attendance": {Subject: "00000000-0000-7000-8000-000000000e0c", Username: "svc-attendance", Name: "Absensi", Grants: catalog.Grants{
		"pm.workShift": {"read"}, "pm.workPattern": {"read"}, "pm.attendanceCode": {"read"}, "pm.leaveType": {"read"}, "pm.overtimeRule": {"read"},
		"pm.attendanceLocation": {"read"}, "pm.employee": {"read"}, "pm.orgUnit": {"read"}, "pm.workLocation": {"read"}, "pm.workCalendar": {"read"}, "pm.holiday": {"read"}, "em.essLink": {"read"},
		"ess.feed": {"create"}, "notify.send": {"create"},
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

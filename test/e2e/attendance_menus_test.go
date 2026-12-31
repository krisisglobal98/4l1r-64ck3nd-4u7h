//go:build e2e

package e2e

import (
	"fmt"
	"testing"

	"alir.local/auth-service/internal/auth"
)

// Absensi, Tahap 0: the module's menus, the employee's own menus in Employee Self Service, the explicit menu for medical
// documents and the service account of ALIR_ATTENDANCE_SERVICE.
func TestAttendanceMenus(t *testing.T) {
	a := admin(t)

	t.Run("ABA01 the catalog: the module, its masters in Portal Master, the employee's menus in ESS; only the medical menu is explicit", func(t *testing.T) {
		x := must(t, a.do(t, "GET", "/access/catalog", nil), 200)
		in, explicit := map[string]string{}, map[string]bool{}
		for _, m := range x.List {
			for _, it := range m["menus"].([]any) {
				menu := it.(map[string]any)
				in[menu["id"].(string)] = m["id"].(string)
				explicit[menu["id"].(string)] = menu["explicit"] == true
			}
		}
		for id, module := range map[string]string{"pm.workPattern": "portal-master", "pm.attendanceCode": "portal-master", "pm.leaveType": "portal-master", "pm.overtimeRule": "portal-master", "pm.attendanceLocation": "portal-master",
			"ess.attendance": "employee-self-service", "ess.leave": "employee-self-service", "attendance.daily": "attendance", "attendance.schedule": "attendance",
			"attendance.team": "attendance", "attendance.leave": "attendance", "attendance.overtime": "attendance", "attendance.period": "attendance",
			"attendance.report": "attendance", "attendance.device": "attendance", "attendance.medical": "attendance"} {
			if in[id] != module {
				t.Errorf("%s is in %q, want %q", id, in[id], module)
			}
			if explicit[id] != (id == "attendance.medical") {
				t.Errorf("%s explicit: %v", id, explicit[id])
			}
		}
	})

	t.Run("ABA02 Analyst, Publisher and Viewer ask for themselves and read the masters; nothing of the module is given to them", func(t *testing.T) {
		for role, masters := range map[string]string{"analyst": "[read export]", "publisher": "[read export]", "viewer": "[read]"} {
			u, _ := newUser(t, a, role)
			g := must(t, newClient().login(t, u, "Tetap2026x"), 200).Obj["access"].(map[string]any)["grants"].(map[string]any)
			if fmt.Sprint(g["ess.attendance"]) != "[read create update]" || fmt.Sprint(g["ess.leave"]) != "[read create update]" || fmt.Sprint(g["pm.leaveType"]) != masters || fmt.Sprint(g["pm.overtimeRule"]) != masters || fmt.Sprint(g["pm.attendanceLocation"]) != masters {
				t.Errorf("%s: own %v %v, leave types %v, overtime rules %v, attendance locations %v", role, g["ess.attendance"], g["ess.leave"], g["pm.leaveType"], g["pm.overtimeRule"], g["pm.attendanceLocation"])
			}
			for _, menu := range []string{"daily", "schedule", "team", "leave", "overtime", "period", "report", "device", "medical"} {
				if g["attendance."+menu] != nil {
					t.Errorf("%s holds attendance.%s", role, menu)
				}
			}
		}
	})

	t.Run("ABA03 a role is given the medical menu and only the actions a menu has", func(t *testing.T) {
		code := must(t, a.do(t, "POST", "/roles", map[string]any{"name": "HR Absensi"}), 201).str("code")
		must(t, a.do(t, "PUT", "/roles/"+code+"/permissions", map[string]any{"grants": map[string]any{"attendance.leave": []string{"read", "approve"}, "attendance.medical": []string{"read"}}}), 200)
		if r := a.do(t, "PUT", "/roles/"+code+"/permissions", map[string]any{"grants": map[string]any{"attendance.medical": []string{"read", "export"}}}); r.Status != 422 {
			t.Errorf("unknown action: %d %s", r.Status, r.Raw)
		}
	})

	t.Run("ABA05 HR makes and uploads overtime orders; a supervisor's menu has no upload", func(t *testing.T) {
		code := must(t, a.do(t, "POST", "/roles", map[string]any{"name": "HR Lembur"}), 201).str("code")
		put := func(menu string, acts ...string) int {
			return a.do(t, "PUT", "/roles/"+code+"/permissions", map[string]any{"grants": map[string]any{menu: acts}}).Status
		}
		if s := put("attendance.overtime", "read", "create", "update", "approve", "reject", "export", "upload"); s != 200 {
			t.Errorf("overtime: %d", s)
		}
		if s := put("attendance.team", "read", "upload"); s != 422 {
			t.Errorf("team upload: %d", s)
		}
	})

	t.Run("ABA04 the service token of Absensi: its subject and only its grants; another service's secret is refused", func(t *testing.T) {
		ask := map[string]any{"service": "attendance", "tenantId": auth.DefaultTenantID}
		if r := serviceToken(t, testProjectSecret, ask); r.Status != 401 {
			t.Errorf("another secret: %d %s", r.Status, r.Raw)
		}
		cl := tokenClaims(t, must(t, serviceToken(t, testAttendanceSecret, ask), 200).str("accessToken"))
		g, _ := cl["grants"].(map[string]any)
		if cl["sub"] != "00000000-0000-7000-8000-000000000e0c" || cl["username"] != "svc-attendance" || cl["tid"] != auth.DefaultTenantID || cl["full"] != nil {
			t.Errorf("claims %v", cl)
		}
		for menu, acts := range map[string]string{"pm.workShift": "[read]", "pm.workPattern": "[read]", "pm.attendanceCode": "[read]", "pm.leaveType": "[read]", "pm.overtimeRule": "[read]", "pm.attendanceLocation": "[read]",
			"pm.employee": "[read]", "pm.orgUnit": "[read]", "pm.workLocation": "[read]", "pm.workCalendar": "[read]", "pm.holiday": "[read]",
			"em.essLink": "[read]", "ess.feed": "[create]", "notify.send": "[create]"} {
			if fmt.Sprint(g[menu]) != acts {
				t.Errorf("%s: %v", menu, g[menu])
			}
		}
		if len(g) != 14 {
			t.Errorf("grants %v", g)
		}
	})
}

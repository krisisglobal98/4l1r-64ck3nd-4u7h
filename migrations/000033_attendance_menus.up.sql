-- Absensi (concept 2026-12-30): its masters in Portal Master (Pola Jadwal pm.workPattern, Kode Kehadiran pm.attendanceCode,
-- Jenis Cuti dan Izin pm.leaveType: a role keeps on them what it can do on Shift Kerja), the employee's own menus in Employee
-- Self Service (Kehadiran Saya ess.attendance, Cuti & Izin Saya ess.leave: for every role that may ask for services there) and
-- the module's menus attendance.*, which the company gives per role. Admin holds the whole catalog but the explicit menu
-- attendance.medical (Lampiran Medis).
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, m.menu, g.actions FROM auth.role_grant g
CROSS JOIN (VALUES ('pm.workPattern'), ('pm.attendanceCode'), ('pm.leaveType')) AS m(menu)
WHERE g.menu = 'pm.workShift'
ON CONFLICT (role_id, menu) DO NOTHING;

INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, m.menu, ARRAY['read', 'create', 'update'] FROM auth.role_grant g
CROSS JOIN (VALUES ('ess.attendance'), ('ess.leave')) AS m(menu)
WHERE g.menu = 'ess.service' AND 'create' = ANY(g.actions)
ON CONFLICT (role_id, menu) DO NOTHING;

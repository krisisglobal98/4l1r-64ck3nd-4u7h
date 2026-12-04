-- Employee Management, stage 0 (concept 2026-12-04): the module's real menus replace the template's.
--   em.employee    Data Karyawan (kept; the template's approve action goes: approvals follow Pengaturan Persetujuan)
--   em.private     Data Pribadi & Sensitif: an explicit menu, full access (Admin) does not include it (decision E9)
--   em.assignment  Penugasan & Status (from the template's em.mutation, Mutasi & Promosi)
--   em.correction, em.request, em.team, em.report, em.audit: new, granted by the roles an administrator makes
--   em.structure goes (the organisation is Portal Master's); em.attendance goes (Absensi will be its own module)
-- and the Portal Master masters pm.workLocation (Lokasi Kerja) and pm.changeReason (Alasan Perubahan), which a role
-- holds as it holds pm.employmentStatus (Jenis Hubungan Kerja).
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, 'em.assignment', ARRAY(SELECT a FROM unnest(g.actions) a
    WHERE a IN ('read', 'create', 'update', 'delete', 'submit', 'approve', 'reject') ORDER BY array_position(
    ARRAY['read', 'create', 'update', 'delete', 'submit', 'approve', 'reject'], a))
FROM auth.role_grant g WHERE g.menu = 'em.mutation'
ON CONFLICT (role_id, menu) DO NOTHING;
DELETE FROM auth.role_grant WHERE menu IN ('em.mutation', 'em.structure', 'em.attendance');
UPDATE auth.role_grant SET actions = array_remove(actions, 'approve') WHERE menu = 'em.employee';
DELETE FROM auth.role_grant WHERE cardinality(actions) = 0;

-- The built-in Analyst reads the reports, as it reads the employees.
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT r.id, 'em.report', ARRAY['read', 'export'] FROM auth.role r
WHERE r.is_system AND r.code = 'analyst' AND NOT r.is_deleted
ON CONFLICT (role_id, menu) DO NOTHING;

INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, m.menu, g.actions FROM auth.role_grant g
CROSS JOIN (VALUES ('pm.workLocation'), ('pm.changeReason')) AS m(menu)
WHERE g.menu = 'pm.employmentStatus'
ON CONFLICT (role_id, menu) DO NOTHING;

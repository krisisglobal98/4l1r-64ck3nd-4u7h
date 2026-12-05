-- Employee Self Service (concept 2026-12-04):
--   ess.service         Layanan & Pengajuan Saya: every role that opens Profil Saya asks for services too
--   ess.onBehalf        Pengajuan atas Nama (S13, S17): granted by the roles an administrator makes for unit admins
--   em.service, em.serviceSensitive (explicit: full access excludes it), em.announcement, em.serviceReport: the HR side,
--                       granted by the roles an administrator makes
--   pm.employeeServiceType, pm.employeeServiceTeam: held by a role as it holds pm.employeeDocumentType
-- and the template's ess.leave, ess.claim, ess.payslip go (S11): leave, claims and payslips come back as the menus of
-- their own modules when those are built.
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, 'ess.service', ARRAY['read', 'create', 'update'] FROM auth.role_grant g
WHERE g.menu = 'ess.profile' AND 'read' = ANY (g.actions)
ON CONFLICT (role_id, menu) DO NOTHING;

INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, m.menu, g.actions FROM auth.role_grant g
CROSS JOIN (VALUES ('pm.employeeServiceType'), ('pm.employeeServiceTeam')) AS m(menu)
WHERE g.menu = 'pm.employeeDocumentType'
ON CONFLICT (role_id, menu) DO NOTHING;

DELETE FROM auth.role_grant WHERE menu IN ('ess.leave', 'ess.claim', 'ess.payslip');

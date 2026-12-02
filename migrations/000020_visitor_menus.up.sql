-- Buku Tamu (visits in ALIR_MVISIT_SERVICE): its masters in Portal Master (Jenis Tamu pm.visitorType, Tujuan Kunjungan
-- pm.visitPurpose, Pos Penerimaan pm.receptionPost, Penerima Tamu Unit pm.unitReceiver) and the module's menus
-- (visitor.desk, visitor.my, visitor.unit, visitor.emergency, visitor.report, visitor.manage).
-- A role keeps on the four masters what it can do on Gedung & Kantor. The built-in roles get Tamu Saya (every employee
-- may be someone's host); desk officers, security, unit watchers, reports and managers are roles an administrator
-- makes and grants in Peran & Hak Akses. Admin needs no rows (it holds the whole catalog).
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, m.menu, g.actions FROM auth.role_grant g
CROSS JOIN (VALUES ('pm.visitorType'), ('pm.visitPurpose'), ('pm.receptionPost'), ('pm.unitReceiver')) AS m(menu)
WHERE g.menu = 'pm.building'
ON CONFLICT (role_id, menu) DO NOTHING;

INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT r.id, 'visitor.my', ARRAY['read', 'update'] FROM auth.role r
WHERE r.is_system AND r.code IN ('analyst', 'publisher', 'viewer') AND NOT r.is_deleted
ON CONFLICT (role_id, menu) DO NOTHING;

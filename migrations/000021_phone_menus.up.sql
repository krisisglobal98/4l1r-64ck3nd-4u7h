-- Phone Extension (favourites and correction reports in ALIR_PHONE_SERVICE): its masters in Portal Master (Sistem Telepon
-- pm.phoneSystem, Nomor Ekstensi pm.phoneExtension, Kontak Layanan pm.serviceContact, Pengecualian Direktori
-- pm.directoryException, Alias Unit pm.unitAlias) and the module's menus (phone.directory, phone.request, phone.unit,
-- phone.report).
-- A role keeps on the masters what it can do on Gedung & Kantor, except Pengecualian Direktori: who is hidden and why is
-- for the roles an administrator grants it to. The built-in roles get Direktori and Laporkan Data (every employee looks
-- up a number and may report a wrong one); unit verifiers and reports are roles an administrator makes. Admin needs no
-- rows (it holds the whole catalog).
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, m.menu, g.actions FROM auth.role_grant g
CROSS JOIN (VALUES ('pm.phoneSystem'), ('pm.phoneExtension'), ('pm.serviceContact'), ('pm.unitAlias')) AS m(menu)
WHERE g.menu = 'pm.building'
ON CONFLICT (role_id, menu) DO NOTHING;

INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT r.id, m.menu, m.actions FROM auth.role r
CROSS JOIN (VALUES ('phone.directory', ARRAY['read']), ('phone.request', ARRAY['read', 'create'])) AS m(menu, actions)
WHERE r.is_system AND r.code IN ('analyst', 'publisher', 'viewer') AND NOT r.is_deleted
ON CONFLICT (role_id, menu) DO NOTHING;

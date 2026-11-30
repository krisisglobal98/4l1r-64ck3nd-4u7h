-- e-Arsip masters in Portal Master: Jadwal Retensi pm.retentionSchedule, Tingkat Kerahasiaan pm.securityLevel,
-- Kategori Perlindungan pm.protectionCategory, Klasifikasi Arsip pm.archiveClass. A role keeps on them what it can do
-- on Hari Libur (another company-wide master). Admin needs no rows. Every signed-in user reads the classes in use
-- through Portal Master's own read route (/pm/archive-classes).
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, m.menu, g.actions FROM auth.role_grant g
CROSS JOIN (VALUES ('pm.retentionSchedule'), ('pm.securityLevel'), ('pm.protectionCategory'), ('pm.archiveClass')) AS m(menu)
WHERE g.menu = 'pm.holiday'
ON CONFLICT (role_id, menu) DO NOTHING;

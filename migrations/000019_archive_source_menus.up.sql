-- Serah Arsip masters in Portal Master (e-Arsip Tahap 2B): Sumber Arsip pm.archiveSource and Peta Klasifikasi Sumber
-- pm.archiveSourceMap. A role keeps on them what it can do on Klasifikasi Arsip. Admin needs no rows. e-Arsip reads a
-- registered source through Portal Master's own read route (/pm/archive-sources/{key}) with the person's token.
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, m.menu, g.actions FROM auth.role_grant g
CROSS JOIN (VALUES ('pm.archiveSource'), ('pm.archiveSourceMap')) AS m(menu)
WHERE g.menu = 'pm.archiveClass'
ON CONFLICT (role_id, menu) DO NOTHING;

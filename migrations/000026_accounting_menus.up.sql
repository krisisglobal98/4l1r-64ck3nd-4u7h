-- Accounting & Finance (books in ALIR_ACCOUNTING_SERVICE): its foundation masters in Portal Master (Badan Hukum
-- pm.legalEntity, Tempat Kegiatan Usaha pm.taxRegistration, Dimensi pm.dimension, Nilai Dimensi pm.dimensionValue,
-- Penentuan Akun pm.accountDetermination; the global Template COA pm.coaTemplate and pm.coaTemplateAccount) and the
-- module's menus (acct.journal, acct.report, acct.period, acct.openingBalance, acct.exception, acct.audit).
-- A role keeps on the company masters what it can do on Bagan Akun (pm.account), and may read the templates.
-- The module's menus go to no built-in role: an administrator makes the finance roles in Peran & Hak Akses (Admin
-- needs no rows: it holds the whole catalog).
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, m.menu, g.actions FROM auth.role_grant g
CROSS JOIN (VALUES ('pm.legalEntity'), ('pm.taxRegistration'), ('pm.dimension'), ('pm.dimensionValue'), ('pm.accountDetermination')) AS m(menu)
WHERE g.menu = 'pm.account'
ON CONFLICT (role_id, menu) DO NOTHING;

INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, m.menu, ARRAY['read'] FROM auth.role_grant g
CROSS JOIN (VALUES ('pm.coaTemplate'), ('pm.coaTemplateAccount')) AS m(menu)
WHERE g.menu = 'pm.account' AND 'read' = ANY (g.actions)
ON CONFLICT (role_id, menu) DO NOTHING;

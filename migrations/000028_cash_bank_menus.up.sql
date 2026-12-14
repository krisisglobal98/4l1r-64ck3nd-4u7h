-- Accounting Phase 2 (Kas & Bank): Profil Mutasi Bank in Portal Master (pm.bankStatementProfile: a role keeps what it
-- can do on Rekening Bank Perusahaan) and the module's menus acct.cash, acct.bankStatement, acct.reconciliation (no
-- built-in role; Admin holds the whole catalog). Konflik Hak KH003: whoever makes cash documents does not approve them.
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, 'pm.bankStatementProfile', g.actions FROM auth.role_grant g
WHERE g.menu = 'pm.companyBankAccount'
ON CONFLICT (role_id, menu) DO NOTHING;

INSERT INTO auth.grant_conflict (tenant_id, code, name, description, menu_a, action_a, menu_b, action_b, created_by)
SELECT t.id, 'KH003', 'Membuat dan menyetujui kas & bank', 'Pembuat Kas Masuk, Kas Keluar, atau Transfer tidak memegang hak menyetujuinya.',
    'acct.cash', 'create', 'acct.cash', 'approve', '00000000-0000-7000-8000-000000000000'::uuid
FROM auth.tenant t
ON CONFLICT DO NOTHING;

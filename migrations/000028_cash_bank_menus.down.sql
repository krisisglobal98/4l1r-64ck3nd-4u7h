DELETE FROM auth.grant_conflict WHERE code = 'KH003';
DELETE FROM auth.role_grant WHERE menu IN ('pm.bankStatementProfile', 'acct.cash', 'acct.bankStatement', 'acct.reconciliation');

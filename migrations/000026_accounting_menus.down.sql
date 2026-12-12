DELETE FROM auth.role_grant WHERE menu IN ('pm.legalEntity', 'pm.taxRegistration', 'pm.dimension', 'pm.dimensionValue', 'pm.accountDetermination',
    'pm.coaTemplate', 'pm.coaTemplateAccount')
    OR menu LIKE 'acct.%';

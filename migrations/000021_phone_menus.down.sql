DELETE FROM auth.role_grant WHERE menu IN ('pm.phoneSystem', 'pm.phoneExtension', 'pm.serviceContact', 'pm.directoryException', 'pm.unitAlias')
    OR menu LIKE 'phone.%';

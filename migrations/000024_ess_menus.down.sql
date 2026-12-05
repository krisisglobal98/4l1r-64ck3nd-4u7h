DELETE FROM auth.role_grant WHERE menu IN ('ess.service', 'ess.onBehalf', 'em.service', 'em.serviceSensitive', 'em.announcement', 'em.serviceReport',
    'pm.employeeServiceType', 'pm.employeeServiceTeam');

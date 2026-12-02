DELETE FROM auth.role_grant WHERE menu IN ('pm.visitorType', 'pm.visitPurpose', 'pm.receptionPost', 'pm.unitReceiver')
    OR menu LIKE 'visitor.%';

INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT role_id, 'em.mutation', actions FROM auth.role_grant WHERE menu = 'em.assignment'
ON CONFLICT (role_id, menu) DO NOTHING;
DELETE FROM auth.role_grant WHERE menu IN ('em.private', 'em.assignment', 'em.correction', 'em.request', 'em.team', 'em.report', 'em.audit',
    'pm.workLocation', 'pm.changeReason');

DELETE FROM auth.role_grant WHERE menu = 'pm.overtimeRule';
UPDATE auth.role_grant SET actions = array_remove(array_remove(actions, 'create'), 'upload') WHERE menu = 'attendance.overtime';

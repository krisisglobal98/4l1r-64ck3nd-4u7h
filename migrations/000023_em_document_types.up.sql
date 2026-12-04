-- Employee Management, stage 5 (documents): the Portal Master master Jenis Dokumen Karyawan (menu
-- pm.employeeDocumentType), held by a role as it holds pm.employmentStatus (Jenis Hubungan Kerja).
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, 'pm.employeeDocumentType', g.actions FROM auth.role_grant g
WHERE g.menu = 'pm.employmentStatus'
ON CONFLICT (role_id, menu) DO NOTHING;

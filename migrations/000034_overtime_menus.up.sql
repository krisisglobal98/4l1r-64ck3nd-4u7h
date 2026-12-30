-- Absensi, Tahap 4 (lembur): the master Aturan Lembur (pm.overtimeRule: a role keeps on it what it can do on Jenis Cuti dan
-- Izin), and the menu Lembur (attendance.overtime) gains create and upload for who may already change overtime there.
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, 'pm.overtimeRule', g.actions FROM auth.role_grant g WHERE g.menu = 'pm.leaveType'
ON CONFLICT (role_id, menu) DO NOTHING;

UPDATE auth.role_grant g SET actions = ARRAY(SELECT a FROM unnest(ARRAY['read', 'create', 'update', 'approve', 'reject', 'export', 'upload']) a
    WHERE a = ANY(g.actions) OR a IN ('create', 'upload'))
WHERE g.menu = 'attendance.overtime' AND 'update' = ANY(g.actions);

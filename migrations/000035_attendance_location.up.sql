-- Absensi, Tahap 6 (absen dari ponsel): the master Lokasi Absen (pm.attendanceLocation). A role keeps on it what it can do on
-- Jenis Cuti dan Izin.
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, 'pm.attendanceLocation', g.actions FROM auth.role_grant g WHERE g.menu = 'pm.leaveType'
ON CONFLICT (role_id, menu) DO NOTHING;

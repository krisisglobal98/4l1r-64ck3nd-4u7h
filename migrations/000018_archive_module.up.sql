-- e-Arsip module (its records in ALIR_ARCHIVE_SERVICE): Arsip archive.record and Pengelola Arsip archive.manage.
-- The built-in roles find and read records within their authority (Analis, Pembaca); Penerbit also registers,
-- declares (post) and adds versions for its own unit. Archivists (archive.manage) and other roles get nothing until an
-- administrator grants them in Peran & Hak Akses. Admin needs no rows (it holds the whole catalog).
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT r.id, 'archive.record', ARRAY['read'] FROM auth.role r
WHERE r.is_system AND r.code IN ('analyst', 'viewer') AND NOT r.is_deleted
ON CONFLICT (role_id, menu) DO NOTHING;

INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT r.id, 'archive.record', ARRAY['read', 'create', 'update', 'delete', 'post', 'export', 'upload'] FROM auth.role r
WHERE r.is_system AND r.code = 'publisher' AND NOT r.is_deleted
ON CONFLICT (role_id, menu) DO NOTHING;

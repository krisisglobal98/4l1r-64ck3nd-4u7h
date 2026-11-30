-- Kalender Perusahaan module (Kalender calendar.event, Pengelola Agenda calendar.agenda) and its Portal Master masters
-- (Kalender Kerja pm.workCalendar, Jenis Agenda pm.agendaType; Hari Libur pm.holiday already exists).
-- A role keeps on the new masters what it can do on Hari Libur. The built-in roles keep their own events (Kalender);
-- Publisher also manages the company agenda (company events, restricted agenda types such as HR agendas). Other roles
-- get nothing: an administrator grants them in Peran & Hak Akses. Admin needs no rows (it holds the whole catalog).
-- Every signed-in user reads holidays, working days and agenda types through Portal Master's own read routes.
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, m.menu, g.actions FROM auth.role_grant g CROSS JOIN (VALUES ('pm.workCalendar'), ('pm.agendaType')) AS m(menu)
WHERE g.menu = 'pm.holiday'
ON CONFLICT (role_id, menu) DO NOTHING;

INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT r.id, 'calendar.event', ARRAY['read', 'create', 'update', 'delete', 'upload'] FROM auth.role r
WHERE r.is_system AND r.code IN ('analyst', 'publisher', 'viewer') AND NOT r.is_deleted
ON CONFLICT (role_id, menu) DO NOTHING;

INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT r.id, 'calendar.agenda', ARRAY['read', 'create', 'update', 'delete'] FROM auth.role r
WHERE r.is_system AND r.code = 'publisher' AND NOT r.is_deleted
ON CONFLICT (role_id, menu) DO NOTHING;

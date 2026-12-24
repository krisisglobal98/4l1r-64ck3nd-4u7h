-- Project Management (requirements 2026-12-24): its masters in Portal Master (Jenis Proyek pm.projectType, Status Tugas
-- pm.projectStatus, Template Proyek pm.projectTemplate: a role keeps on them what it can do on Grup Kalender, the other
-- master of working together) and the module's menus project.work (Proyek), project.portfolio (Portofolio Proyek) and
-- project.admin (Pengelolaan Proyek). The built-in Analyst, Publisher and Viewer open the module (project.work read,
-- decision P1: every unit), as they do the calendar; making a project is a right the company gives (P2: project.work
-- create). Admin holds the whole catalog.
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, m.menu, g.actions FROM auth.role_grant g
CROSS JOIN (VALUES ('pm.projectType'), ('pm.projectStatus'), ('pm.projectTemplate')) AS m(menu)
WHERE g.menu = 'pm.calendarGroup'
ON CONFLICT (role_id, menu) DO NOTHING;

INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT r.id, 'project.work', ARRAY['read'] FROM auth.role r
WHERE r.is_system AND r.code IN ('analyst', 'publisher', 'viewer') AND NOT r.is_deleted
ON CONFLICT (role_id, menu) DO NOTHING;

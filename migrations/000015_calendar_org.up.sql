-- Kalender stage 2: Grup Kalender (pm.calendarGroup) and Pantau Kalender Unit (calendar.unit).
-- A role keeps on Grup Kalender what it can do on Jenis Agenda. Pantau Kalender Unit (seeing unit events and members'
-- busy time in the units of one's organisation scope) is granted by an administrator only: heads of units see their
-- units anyway, from their positions in Portal Master. Admin needs no rows (it holds the whole catalog).
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, 'pm.calendarGroup', g.actions FROM auth.role_grant g WHERE g.menu = 'pm.agendaType'
ON CONFLICT (role_id, menu) DO NOTHING;

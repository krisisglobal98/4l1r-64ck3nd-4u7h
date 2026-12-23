-- Ticket Support (requirements 2026-12-23): its masters in Portal Master (Kategori Tiket pm.ticketCategory, Prioritas &
-- SLA pm.ticketPriority, Tim Penanganan pm.ticketTeam, Kode Penyelesaian pm.ticketResolution: a role keeps on them what
-- it can do on Tim Layanan Karyawan, the other helpdesk-team master) and the module's menus ticket.desk (Antrean Tim:
-- agents, who must also be members of a Tim Penanganan) and ticket.report (Laporan Layanan). No built-in role gets the
-- module's menus (Admin holds the whole catalog); making and following one's own tickets needs no grant.
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, m.menu, g.actions FROM auth.role_grant g
CROSS JOIN (VALUES ('pm.ticketCategory'), ('pm.ticketPriority'), ('pm.ticketTeam'), ('pm.ticketResolution')) AS m(menu)
WHERE g.menu = 'pm.employeeServiceTeam'
ON CONFLICT (role_id, menu) DO NOTHING;

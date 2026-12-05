-- The template masters Jenis Cuti, Jenis Izin and Jenis Reimbursement leave Portal Master's Employee Self Service group:
-- they belong to the Absensi & Cuti and Reimbursement modules and come back as their masters when those are built
-- (Employee Self Service decision S12: ESS owns no other module's data).
DELETE FROM auth.role_grant WHERE menu IN ('pm.leaveType', 'pm.permitType', 'pm.reimbursementType');

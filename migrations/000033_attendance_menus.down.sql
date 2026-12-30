DELETE FROM auth.role_grant WHERE menu IN ('pm.workPattern', 'pm.attendanceCode', 'pm.leaveType', 'ess.attendance', 'ess.leave') OR menu LIKE 'attendance.%';

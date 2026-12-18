-- READ-ONLY check. Safe to run. It changes nothing.
-- Run in: Supabase Dashboard -> SQL Editor -> New query -> paste -> Run.

-- 1) Do the columns the backend expects exist?
SELECT column_name, data_type, column_default
FROM information_schema.columns
WHERE table_schema = 'public' AND table_name = 'users_info'
ORDER BY ordinal_position;

-- 2) Any role values other than 'admin' / 'user'? (should return 0 rows)
SELECT id, email, role FROM users_info WHERE role NOT IN ('admin', 'user') OR role IS NULL;

-- 3) Any emails that differ only by upper/lower case? (should return 0 rows)
SELECT LOWER(email) AS email, COUNT(*) FROM users_info GROUP BY LOWER(email) HAVING COUNT(*) > 1;

-- 4) How many admins exist right now?
SELECT COUNT(*) AS admin_count FROM users_info WHERE role = 'admin';

-- OPTIONAL but recommended. Run ONLY after 01_check_users_info.sql returned
-- 0 rows for checks 2 and 3. Nothing here deletes or changes your records.
-- Run in: Supabase Dashboard -> SQL Editor -> New query -> paste -> Run.

-- A) Only allow the two valid roles.
ALTER TABLE users_info
  ADD CONSTRAINT users_info_role_check CHECK (role IN ('admin', 'user'));

-- B) Make email unique regardless of upper/lower case (login relies on this).
CREATE UNIQUE INDEX IF NOT EXISTS users_info_email_lower_key
  ON users_info (LOWER(email));

-- C) Block Supabase's public REST API (anon key) from reading this table.
--    Your backend connects directly with DATABASE_URL, which bypasses this, so it keeps working.
--    SKIP THIS if your frontend talks to users_info through supabase-js.
ALTER TABLE users_info ENABLE ROW LEVEL SECURITY;

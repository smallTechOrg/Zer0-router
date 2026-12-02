UPDATE orgs SET name = 'admin@smalltech.in', updated_at = NOW()
 WHERE id = '05413042-c2b4-4319-9cec-c82d8fab8b00' AND zer0_tenant = 'smalltech';
DROP INDEX IF EXISTS orgs_zer0_tenant;
ALTER TABLE orgs DROP COLUMN IF EXISTS zer0_tenant;

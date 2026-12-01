DROP INDEX IF EXISTS users_zer0_identity;
ALTER TABLE users DROP COLUMN IF EXISTS zer0_sub,
                  DROP COLUMN IF EXISTS zer0_tenant;

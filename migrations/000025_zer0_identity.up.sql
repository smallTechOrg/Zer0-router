-- Zer0 sign-in: link a router0 user to its Zer0 identity (tenant, sub).
ALTER TABLE users ADD COLUMN zer0_tenant TEXT,
                  ADD COLUMN zer0_sub    TEXT;
CREATE UNIQUE INDEX users_zer0_identity ON users (zer0_tenant, zer0_sub) WHERE zer0_sub IS NOT NULL;

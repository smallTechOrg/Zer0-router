-- An org belongs to a Zer0 tenant: everyone who signs in through that tenant lands in it.
ALTER TABLE orgs ADD COLUMN zer0_tenant TEXT;
CREATE UNIQUE INDEX orgs_zer0_tenant ON orgs (zer0_tenant) WHERE zer0_tenant IS NOT NULL;

-- Production: the org that holds smallTech's service tokens and provider keys (until now named after
-- its first user, admin@smalltech.in) becomes the smalltech tenant's org. A no-op on any other database.
UPDATE orgs SET zer0_tenant = 'smalltech', name = 'smallTech', updated_at = NOW()
 WHERE id = '05413042-c2b4-4319-9cec-c82d8fab8b00'
   AND NOT EXISTS (SELECT 1 FROM orgs WHERE zer0_tenant = 'smalltech');

-- 0002_hierarchical_orgs_ldap_ou.sql
-- Hierarchical Sub-Organizations & Bidirectional LDAP OrganizationalUnit (OU) Mapping

ALTER TABLE ca_organizations ADD COLUMN parent_id TEXT REFERENCES ca_organizations(id) ON DELETE SET NULL;
ALTER TABLE ca_organizations ADD COLUMN ldap_ou_dn TEXT;

CREATE INDEX IF NOT EXISTS idx_ca_organizations_parent_id ON ca_organizations(parent_id);
CREATE INDEX IF NOT EXISTS idx_ca_organizations_ldap_ou_dn ON ca_organizations(ldap_ou_dn COLLATE NOCASE);

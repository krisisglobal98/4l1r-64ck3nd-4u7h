-- The modules a company (tenant) uses: NULL = every module of the installation. A company that uses only some (e.g.
-- GEX: Freight Forwarding and what it needs) sees only those, whatever the roles of its members; Authentication is
-- always kept so its administrators manage members and roles.
ALTER TABLE auth.tenant ADD COLUMN modules text[] NULL;

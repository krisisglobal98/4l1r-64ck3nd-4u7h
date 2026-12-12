-- Konflik Hak (Accounting & Finance K13: blocked): pairs of menu actions one person must never hold together, from
-- their primary and additional roles combined (segregation of duties). Assigning roles or changing a role's grants so
-- that an account would hold both sides is refused, naming the pair and the accounts. Admin (the whole catalog) is not
-- checked: it is the system administrator, not a user of transactions. Each company keeps its own list; every company
-- starts with the pairs of the Accounting module.
CREATE TABLE auth.grant_conflict (
    id          uuid         NOT NULL DEFAULT auth.uuid_v7(),
    tenant_id   uuid         NOT NULL,
    code        varchar(40)  NOT NULL,
    name        varchar(150) NOT NULL,
    description varchar(500) NULL,
    menu_a      varchar(60)  NOT NULL,
    action_a    varchar(20)  NOT NULL,
    menu_b      varchar(60)  NOT NULL,
    action_b    varchar(20)  NOT NULL,
    is_active   boolean      NOT NULL DEFAULT true,
    is_deleted  boolean      NOT NULL DEFAULT false,
    created_at  timestamptz  NOT NULL DEFAULT now(),
    created_by  uuid         NOT NULL,
    updated_at  timestamptz  NULL,
    updated_by  uuid         NULL,
    deleted_at  timestamptz  NULL,
    deleted_by  uuid         NULL,
    version     integer      NOT NULL DEFAULT 1,
    CONSTRAINT grant_conflict_pkey PRIMARY KEY (id),
    CONSTRAINT grant_conflict_tenant_fk FOREIGN KEY (tenant_id) REFERENCES auth.tenant (id),
    CONSTRAINT grant_conflict_pair_check CHECK ((menu_a, action_a) <> (menu_b, action_b))
);
CREATE UNIQUE INDEX grant_conflict_code ON auth.grant_conflict (tenant_id, lower(code));
CREATE UNIQUE INDEX grant_conflict_pair_live ON auth.grant_conflict (tenant_id, LEAST(menu_a || ':' || action_a, menu_b || ':' || action_b),
    GREATEST(menu_a || ':' || action_a, menu_b || ':' || action_b)) WHERE NOT is_deleted;

INSERT INTO auth.grant_conflict (tenant_id, code, name, description, menu_a, action_a, menu_b, action_b, created_by)
SELECT t.id, x.code, x.name, x.description, x.ma, x.aa, x.mb, x.ab, '00000000-0000-7000-8000-000000000000'::uuid
FROM auth.tenant t CROSS JOIN (VALUES
    ('KH001', 'Membuat dan menyetujui jurnal', 'Pembuat jurnal tidak memegang hak menyetujui jurnal (maker-checker).', 'acct.journal', 'create', 'acct.journal', 'approve'),
    ('KH002', 'Menyetujui jurnal dan membuka ulang periode', 'Penyetuju jurnal tidak dapat membuka ulang periode yang sudah ditutup.', 'acct.journal', 'approve', 'acct.period', 'approve')
) AS x(code, name, description, ma, aa, mb, ab)
ON CONFLICT DO NOTHING;

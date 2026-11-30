-- More than one role per member (e-Arsip decision 5): the membership keeps its primary role (shown, claim `role`,
-- the Admin safeguards) and may hold additional roles here. Access is the union of the grants of every active role,
-- still limited by the modules of the member's unit; any Admin role gives full access.
CREATE TABLE auth.membership_role (
    membership_id           uuid         NOT NULL,
    role_id                 uuid         NOT NULL,
    tenant_id               uuid         NOT NULL,
    created_at              timestamptz  NOT NULL DEFAULT now(),
    created_by              uuid         NOT NULL,
    CONSTRAINT membership_role_pkey PRIMARY KEY (membership_id, role_id),
    CONSTRAINT membership_role_membership_fk FOREIGN KEY (membership_id) REFERENCES auth.membership (id) ON DELETE CASCADE,
    CONSTRAINT membership_role_role_fk FOREIGN KEY (role_id) REFERENCES auth.role (id)
);
CREATE INDEX idx_membership_role_role ON auth.membership_role (role_id);
CREATE INDEX idx_membership_role_tenant ON auth.membership_role (tenant_id);

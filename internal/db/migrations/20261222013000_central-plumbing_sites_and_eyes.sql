-- +goose Up

-- A routing domain where an IP address is unique. Every routable address in Panoptes is
-- (address_space_id, ip).
CREATE TABLE address_spaces (
    org_id           text        NOT NULL REFERENCES organizations,
    address_space_id text        NOT NULL CHECK (address_space_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    name             text        NOT NULL CHECK (name <> ''),
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, address_space_id),
    UNIQUE (org_id, name)
);

-- A physical or administrative location. Sites that share routing share an address space.
CREATE TABLE sites (
    org_id           text        NOT NULL REFERENCES organizations,
    site_id          text        NOT NULL CHECK (site_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    name             text        NOT NULL CHECK (name <> ''),
    -- The site's own address space. Its ranges may still be in others, such as a VRF.
    address_space_id text        NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, site_id),
    UNIQUE (org_id, name),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces
);

-- A collector. Its row outlives its keys, because what it observed refers to it, so the
-- application can't delete one. Revoking its key is what shuts it out.
CREATE TABLE eyes (
    org_id                  text        NOT NULL REFERENCES organizations,
    eye_id                  text        NOT NULL CHECK (eye_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    site_id                 text        NOT NULL,
    name                    text        NOT NULL CHECK (name <> ''),
    -- A host has one routing table, so every routed range of an eye is in this one
    -- address space. It starts out as the site's own.
    routed_address_space_id text        NOT NULL,
    created_at              timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, eye_id),
    UNIQUE (org_id, name),
    UNIQUE (org_id, eye_id, routed_address_space_id), -- what ranges refer to
    FOREIGN KEY (org_id, site_id) REFERENCES sites,
    FOREIGN KEY (org_id, routed_address_space_id) REFERENCES address_spaces
);

-- The public keys an eye has enrolled with. Enrolling again revokes the old pair and adds
-- a new one, so at most one is active.
CREATE TABLE eye_keys (
    org_id      text        NOT NULL,
    eye_id      text        NOT NULL,
    -- The eye's identity: it signs the nonce for a JWT renewal with this nkey.
    nkey        text        NOT NULL UNIQUE CHECK (nkey ~ '^U[A-Z2-7]{55}$'),
    -- What the api seals the eye's secrets to.
    curve_key   text        NOT NULL UNIQUE CHECK (curve_key ~ '^X[A-Z2-7]{55}$'),
    enrolled_at timestamptz NOT NULL DEFAULT now(),
    revoked_at  timestamptz,
    PRIMARY KEY (org_id, eye_id, nkey),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
CREATE UNIQUE INDEX eye_keys_active ON eye_keys (org_id, eye_id) WHERE revoked_at IS NULL;

-- One-time tokens that let an eye enroll into a site. Only a hash is kept: the token
-- itself is shown once.
CREATE TABLE enrollment_tokens (
    org_id         text        NOT NULL,
    token_id       text        NOT NULL,
    site_id        text        NOT NULL,
    secret_hash    bytea       NOT NULL UNIQUE CHECK (octet_length(secret_hash) = 32), -- SHA-256
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    revoked_at     timestamptz,
    used_at        timestamptz,
    used_by_eye_id text,
    PRIMARY KEY (org_id, token_id),
    FOREIGN KEY (org_id, site_id) REFERENCES sites,
    FOREIGN KEY (org_id, used_by_eye_id) REFERENCES eyes,
    CHECK (expires_at > created_at),
    CHECK ((used_at IS NULL) = (used_by_eye_id IS NULL))
);

GRANT SELECT, INSERT, DELETE, UPDATE (name) ON address_spaces TO panoptes_app;
GRANT SELECT, INSERT, DELETE, UPDATE (name, address_space_id) ON sites TO panoptes_app;
GRANT SELECT, INSERT, UPDATE (name, site_id, routed_address_space_id) ON eyes TO panoptes_app;
GRANT SELECT, INSERT, UPDATE (revoked_at) ON eye_keys TO panoptes_app;
GRANT SELECT, INSERT, UPDATE (revoked_at, used_at, used_by_eye_id) ON enrollment_tokens TO panoptes_app;

-- +goose Down
DROP TABLE enrollment_tokens;
DROP TABLE eye_keys;
DROP TABLE eyes;
DROP TABLE sites;
DROP TABLE address_spaces;

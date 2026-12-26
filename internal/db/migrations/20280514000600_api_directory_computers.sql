-- +goose Up

-- Active Directory sources that Panoptes reads computer accounts from.
-- Nothing is written back to the directory.
CREATE TABLE directory_computer_sources (
    org_id           text        NOT NULL REFERENCES organizations,
    source_id        text        NOT NULL,
    name             text        NOT NULL,
    -- Optional link to an Active Directory entry under Settings -> Signing in.
    -- When reuse_login is true, servers, TLS mode, CA, bind DN, secret and refusal pause are that entry's.
    sign_in_id       text,
    reuse_login      boolean     NOT NULL DEFAULT false,
    config           jsonb       NOT NULL,
    secret           bytea,
    revision         bigint      NOT NULL DEFAULT 1,
    enabled          boolean     NOT NULL DEFAULT false,
    turned_off       boolean     NOT NULL DEFAULT false,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    last_server      text,
    -- Permanent ID (objectGUID) of the directory, pinned on first connection and checked on every read.
    directory_root   text        NOT NULL DEFAULT '',
    -- True after an administrator changes the search base; the next complete read deletes out-of-scope rows cleanly.
    base_changed     boolean     NOT NULL DEFAULT false,
    -- When the directory last refused the password that's here, and when it last took the one that's used. A shared one that was refused is
    -- in sign_on_providers.
    refused_at       timestamptz,
    accepted_at      timestamptz,
    -- The revision of sign_in_id's entry whose password that was, to try again once somebody has changed that one.
    sign_in_revision bigint,
    last_read_at     timestamptz,
    last_complete_at timestamptz,
    -- The last read that found something, and how much. Not everything has to be in it.
    last_good_at     timestamptz,
    last_good_count  integer     NOT NULL DEFAULT 0,
    read_requested_at timestamptz,
    reading_since    timestamptz,
    next_read_at     timestamptz,
    failing_since    timestamptz,
    last_error       text        NOT NULL DEFAULT '',
    last_truncated   boolean     NOT NULL DEFAULT false,
    -- Held back when >20% (and at least 10) previously active computers disappear in one complete read;
    -- marked gone automatically once three consecutive complete reads agree.
    drop_held_at     timestamptz,
    drop_held_counted_at timestamptz,
    drop_held_count  integer     NOT NULL DEFAULT 0,
    drop_held_total  integer     NOT NULL DEFAULT 0,
    drop_held_reads  integer     NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, source_id),
    UNIQUE (org_id, name),
    FOREIGN KEY (org_id, sign_in_id) REFERENCES sign_on_providers (org_id, provider_id),
    CHECK (reuse_login AND sign_in_id IS NOT NULL OR NOT reuse_login AND secret IS NOT NULL)
);

-- Computers read from an Active Directory source, keyed by the directory's permanent objectGUID.
CREATE TABLE directory_computers (
    org_id           text        NOT NULL,
    source_id        text        NOT NULL,
    object_id        text        NOT NULL,
    object_sid       text        NOT NULL DEFAULT '',
    dn               text        NOT NULL,
    dns_host_name    text        NOT NULL DEFAULT '',
    cn               text        NOT NULL DEFAULT '',
    account_name     text        NOT NULL DEFAULT '',
    -- Raw operatingSystem (preserves edition and LTSC) and operatingSystemVersion from AD.
    os               text        NOT NULL DEFAULT '',
    os_version       text        NOT NULL DEFAULT '',
    -- Parsed Windows release ("Windows 11 24H2", "Windows Server 2025"), or empty for unknown builds and non-Windows.
    release          text        NOT NULL DEFAULT '',
    is_windows       boolean     NOT NULL DEFAULT false,
    -- First read at which os or os_version changed to its current value; NULL before any observed change.
    os_changed_at    timestamptz,
    last_logon_at    timestamptz,
    pwd_last_set_at  timestamptz,
    created_there_at timestamptz,
    -- NULL: the directory doesn't say, and never has.
    disabled         boolean,
    first_read_at    timestamptz NOT NULL,
    last_read_at     timestamptz NOT NULL,
    -- Marked gone only after two consecutive complete reads at least 20 hours apart without the object.
    missed_reads     integer     NOT NULL DEFAULT 0,
    last_miss_at     timestamptz,
    gone_at          timestamptz,
    PRIMARY KEY (org_id, source_id, object_id),
    FOREIGN KEY (org_id, source_id) REFERENCES directory_computer_sources (org_id, source_id) ON DELETE CASCADE
);

CREATE INDEX directory_computers_browse ON directory_computers (
    org_id,
    source_id,
    gone_at NULLS FIRST,
    disabled,
    lower(coalesce(nullif(dns_host_name, ''), nullif(cn, ''), account_name)),
    object_id
);

CREATE INDEX directory_computers_org_browse ON directory_computers (
    org_id,
    gone_at NULLS FIRST,
    disabled,
    lower(coalesce(nullif(dns_host_name, ''), nullif(cn, ''), account_name)),
    object_id
);

-- Two sources can have the same computer, and the list has it once.
CREATE INDEX directory_computers_object ON directory_computers (org_id, object_id);

GRANT SELECT, INSERT, UPDATE, DELETE ON directory_computer_sources, directory_computers TO panoptes_app;

-- What kind of login a try was with: a distinguished name, which is one account, or any other, which could be anybody's. '' is for tries
-- of the version before, and for those of people.
ALTER TABLE sign_on_tries ADD COLUMN login text NOT NULL DEFAULT '' CHECK (login IN ('', 'dn', 'any'));

-- +goose Down
ALTER TABLE sign_on_tries DROP COLUMN login;
DROP TABLE directory_computers;
DROP TABLE directory_computer_sources;

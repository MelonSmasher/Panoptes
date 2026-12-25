-- +goose Up

-- Where alerts go. internal/notifier/channel reads and writes these tables.
CREATE TABLE notification_channels (
    org_id     text        NOT NULL REFERENCES organizations,
    channel_id text        NOT NULL CHECK (channel_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    name       text        NOT NULL CHECK (name <> ''),
    kind       text        NOT NULL CHECK (kind IN ('webhook', 'email', 'matrix')),
    enabled    boolean     NOT NULL DEFAULT true,
    -- What it takes to reach it, which depends on the kind, but no secrets.
    config     jsonb       NOT NULL,
    -- The key that signs a webhook, or the password of a mail account, encrypted with a key
    -- that isn't in the database (see internal/db/secrets).
    secret     bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    -- The row stays, because deliveries refer to it. Its secret goes.
    deleted_at timestamptz,
    PRIMARY KEY (org_id, channel_id),
    CHECK (deleted_at IS NULL OR secret IS NULL)
);
CREATE UNIQUE INDEX notification_channels_name ON notification_channels (org_id, lower(name)) WHERE deleted_at IS NULL;

-- How each channel has been doing. The notifier writes it.
CREATE TABLE notification_channel_health (
    org_id            text        NOT NULL,
    channel_id        text        NOT NULL,
    last_delivered_at timestamptz,
    -- Since when nothing has worked. NULL: the last delivery did.
    failing_since     timestamptz,
    last_failed_at    timestamptz,
    last_error        text        NOT NULL DEFAULT '',
    -- What an administrator should look into, although alerts are delivered: a list of texts.
    warnings          jsonb       NOT NULL DEFAULT '[]',
    PRIMARY KEY (org_id, channel_id),
    FOREIGN KEY (org_id, channel_id) REFERENCES notification_channels
);

-- Which alerts go to which channels.
CREATE TABLE notification_subscriptions (
    org_id     text        NOT NULL,
    -- What causes the alerts, such as new_device.
    trigger    text        NOT NULL CHECK (trigger ~ '^[a-z][a-z0-9_]{0,63}$'),
    channel_id text        NOT NULL,
    -- false: only those from the sites in notification_subscription_sites.
    all_sites  boolean     NOT NULL,
    -- What to do about devices that make up their MAC addresses, as phones do: put them in a
    -- digest, alert for each one like for any other device, or ignore them.
    randomized text        NOT NULL DEFAULT 'digest' CHECK (randomized IN ('digest', 'alert', 'ignore')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, trigger, channel_id),
    FOREIGN KEY (org_id, channel_id) REFERENCES notification_channels
);

CREATE TABLE notification_subscription_sites (
    org_id     text NOT NULL,
    trigger    text NOT NULL,
    channel_id text NOT NULL,
    site_id    text NOT NULL,
    PRIMARY KEY (org_id, trigger, channel_id, site_id),
    FOREIGN KEY (org_id, trigger, channel_id) REFERENCES notification_subscriptions ON DELETE CASCADE,
    FOREIGN KEY (org_id, site_id) REFERENCES sites ON DELETE CASCADE
);
CREATE INDEX notification_subscription_sites_site ON notification_subscription_sites (org_id, site_id);

-- What people were told, or are about to be. An alert about one event has the event's ID.
CREATE TABLE alerts (
    org_id     text        NOT NULL REFERENCES organizations,
    alert_id   text        NOT NULL,
    type       text        NOT NULL CHECK (type IN ('alert', 'digest', 'test')),
    created_at timestamptz NOT NULL,
    content    json        NOT NULL, -- an alert.Alert
    PRIMARY KEY (org_id, alert_id)
);
CREATE INDEX alerts_age ON alerts (org_id, created_at);

-- Each alert on its way to each place that a channel delivers to: a webhook, a recipient, or
-- a room.
CREATE TABLE alert_deliveries (
    org_id      text        NOT NULL,
    alert_id    text        NOT NULL,
    channel_id  text        NOT NULL,
    target      text        NOT NULL, -- '' if the channel has only one
    created_at  timestamptz NOT NULL,
    -- waiting: it's yet to be delivered, or to be tried again.
    -- failed: it was given up. Somebody can have it tried again.
    -- cancelled: the channel was deleted or changed before it got there.
    state       text        NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'delivered', 'failed', 'cancelled')),
    -- When it was last taken on: by whoever made the alert, or by somebody who wanted it tried
    -- again. It's given up a while after that.
    queued_at   timestamptz NOT NULL,
    attempts    integer     NOT NULL DEFAULT 0,
    -- When to try next. While somebody is trying, it's when others may take over.
    next_at     timestamptz,
    -- Who's trying. It changes with every try, so that one that's late can't overwrite what
    -- came after it.
    attempt_id  text,
    -- The last answer: a status of HTTP or SMTP, and what went wrong.
    status_code integer,
    last_error  text        NOT NULL DEFAULT '',
    finished_at timestamptz,
    PRIMARY KEY (org_id, alert_id, channel_id, target),
    FOREIGN KEY (org_id, alert_id) REFERENCES alerts ON DELETE CASCADE,
    FOREIGN KEY (org_id, channel_id) REFERENCES notification_channels,
    CHECK ((state = 'waiting') = (next_at IS NOT NULL)),
    CHECK ((state = 'waiting') = (finished_at IS NULL))
);
CREATE INDEX alert_deliveries_due ON alert_deliveries (org_id, channel_id, next_at) WHERE state = 'waiting';
CREATE INDEX alert_deliveries_failed ON alert_deliveries (org_id, finished_at) WHERE state = 'failed';
CREATE INDEX alert_deliveries_channel ON alert_deliveries (org_id, channel_id, created_at);

-- Events that go out together, one row for each channel that wants them.
CREATE TABLE alert_digest_items (
    org_id      text        NOT NULL,
    channel_id  text        NOT NULL,
    event_id    text        NOT NULL,
    -- baseline: what a new site, eye or range started out with.
    -- randomized: devices that make up their MAC addresses.
    reason      text        NOT NULL CHECK (reason IN ('baseline', 'randomized')),
    trigger     text        NOT NULL,
    site_id     text,
    occurred_at timestamptz NOT NULL,
    added_at    timestamptz NOT NULL,
    content     json        NOT NULL, -- an alert.Event
    -- The digest it went out in. NULL: it's waiting for one.
    alert_id    text,
    PRIMARY KEY (org_id, channel_id, event_id),
    FOREIGN KEY (org_id, channel_id) REFERENCES notification_channels,
    FOREIGN KEY (org_id, alert_id) REFERENCES alerts ON DELETE CASCADE
);
CREATE INDEX alert_digest_items_waiting ON alert_digest_items (org_id, channel_id, reason, added_at) WHERE alert_id IS NULL;
CREATE INDEX alert_digest_items_alert ON alert_digest_items (org_id, alert_id) WHERE alert_id IS NOT NULL;

GRANT SELECT, INSERT, UPDATE (name, enabled, config, secret, updated_at, deleted_at) ON notification_channels TO panoptes_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON notification_channel_health, notification_subscriptions TO panoptes_app;
GRANT SELECT, INSERT, DELETE ON notification_subscription_sites, alerts TO panoptes_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON alert_deliveries, alert_digest_items TO panoptes_app;

-- +goose Down
DROP TABLE alert_digest_items;
DROP TABLE alert_deliveries;
DROP TABLE alerts;
DROP TABLE notification_subscription_sites;
DROP TABLE notification_subscriptions;
DROP TABLE notification_channel_health;
DROP TABLE notification_channels;

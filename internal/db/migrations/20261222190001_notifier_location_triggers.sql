-- +goose Up

-- Also alert when a device merely went from one access point to another, as phones do all day.
-- Only mac_moved looks at it.
ALTER TABLE notification_subscriptions ADD COLUMN roaming boolean NOT NULL DEFAULT false;

-- The switches and ports that a subscription is for. Only new_on_port has any, and gets no
-- alerts without them.
CREATE TABLE notification_subscription_ports (
    org_id                   text NOT NULL,
    trigger                  text NOT NULL,
    channel_id               text NOT NULL,
    infrastructure_device_id text NOT NULL,
    port                     text NOT NULL, -- an interface's name on the switch. '': all of them
    PRIMARY KEY (org_id, trigger, channel_id, infrastructure_device_id, port),
    FOREIGN KEY (org_id, trigger, channel_id) REFERENCES notification_subscriptions ON DELETE CASCADE,
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);
CREATE INDEX notification_subscription_ports_switch ON notification_subscription_ports (org_id, infrastructure_device_id);

GRANT SELECT, INSERT, DELETE ON notification_subscription_ports TO panoptes_app;

-- +goose Down
DROP TABLE notification_subscription_ports;
ALTER TABLE notification_subscriptions DROP COLUMN roaming;

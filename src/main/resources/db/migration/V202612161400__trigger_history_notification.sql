CREATE TABLE trigger_history_notification (
    uuid UUID PRIMARY KEY,
    trigger_history_uuid UUID NOT NULL REFERENCES trigger_history(uuid) ON UPDATE CASCADE ON DELETE CASCADE,
    execution_uuid UUID REFERENCES execution(uuid) ON UPDATE CASCADE ON DELETE SET NULL,
    notification_profile_uuid UUID REFERENCES notification_profile(uuid) ON UPDATE CASCADE ON DELETE SET NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'DELIVERED', 'FAILED', 'SUPPRESSED')),
    message TEXT
);

CREATE INDEX idx_trigger_history_notification_trigger_history
    ON trigger_history_notification (trigger_history_uuid);
CREATE INDEX idx_trigger_history_notification_execution
    ON trigger_history_notification (execution_uuid);
CREATE INDEX idx_trigger_history_notification_notification_profile
    ON trigger_history_notification (notification_profile_uuid);

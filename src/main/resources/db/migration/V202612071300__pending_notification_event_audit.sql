-- Audit timestamps of the last recorded notification: when its event was created (a scheduled run's events carry the
-- run timestamp) and when the listener read its message. Frequency checks count from event_created and fall back to
-- last_sent_at on rows without it, so both columns share last_sent_at's type (TIMESTAMP without time zone).
ALTER TABLE "pending_notification" ADD COLUMN "event_created" TIMESTAMP NULL;
ALTER TABLE "pending_notification" ADD COLUMN "event_read" TIMESTAMP NULL;

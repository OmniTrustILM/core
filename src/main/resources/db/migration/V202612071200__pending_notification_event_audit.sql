-- Audit information of the notification whose send a suppression row last recorded:
--   event_created: when the event the notification stems from was created. An event raised by a scheduled run carries
--                  the run's scheduled instant (its start truncated to the minute). The frequency check in the
--                  notification listener and the reminder sweep count from it.
--   event_read:    when the notification listener read the notification message from its queue. Audit only, no
--                  decision reads it.
-- Nullable: rows recorded before these columns existed keep none, and the frequency check falls back to last_sent_at
-- for them.
-- Same type as last_sent_at (TIMESTAMP without time zone): the frequency check and the reminder sweep take whichever of
-- event_created and last_sent_at is set, so both must be stored and read back the same way.
ALTER TABLE "pending_notification" ADD COLUMN "event_created" TIMESTAMP NULL;
ALTER TABLE "pending_notification" ADD COLUMN "event_read" TIMESTAMP NULL;

-- Audit information of the notification message whose send a suppression row last recorded: when the message was
-- created and when the notification listener read it. Nullable: rows recorded before these columns existed keep none,
-- and the frequency check falls back to last_sent_at for them.
-- Same type as last_sent_at (TIMESTAMP without time zone): the frequency check and the reminder sweep take whichever of
-- event_created and last_sent_at is set, so both must be stored and read back the same way.
ALTER TABLE "pending_notification" ADD COLUMN "event_created" TIMESTAMP NULL;
ALTER TABLE "pending_notification" ADD COLUMN "event_read" TIMESTAMP NULL;

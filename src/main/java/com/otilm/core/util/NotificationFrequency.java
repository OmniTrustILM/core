package com.otilm.core.util;

import java.time.Duration;
import java.time.OffsetDateTime;
import lombok.experimental.UtilityClass;

/**
 * Decides when a notification profile's frequency allows the next repeated send.
 *
 * <p>
 * Monitoring events are raised by a scheduled job, and a send records the instant the listener decided to send. Two
 * decisions on consecutive runs are a job interval apart give or take how much later the object's message was handled
 * in the earlier run than in the later one, such as its place in the run's batch or a late job start. A strict "more
 * than the frequency has passed" check would then skip every run that comes slightly short: a frequency of one hour
 * would send every two hours, one day every 25 hours. A send is due once the elapsed time is within
 * {@link #DUE_TOLERANCE} of the frequency. Frequency is set in whole hours, so a tolerance below one hour never lets a
 * send through a whole period early.
 *
 * <p>
 * The listener's eligibility check and the non-compliant reminder query both apply this rule, so a reminder the query
 * selects is not suppressed by the listener.
 */
@UtilityClass
public final class NotificationFrequency {

    static final Duration DUE_TOLERANCE = Duration.ofMinutes(15);

    /**
     * Whether a send whose predecessor went out at {@code lastSentAt} is due at {@code now}. A profile without a
     * frequency, or an object never notified, is always due.
     */
    public static boolean isDue(OffsetDateTime lastSentAt, OffsetDateTime now, Duration frequency) {
        if (frequency == null || lastSentAt == null) {
            return true;
        }
        OffsetDateTime nextDueAt = lastSentAt.plus(frequency);
        return !nextDueAt.isAfter(dueBefore(now));
    }

    /**
     * The bound a query compares {@code last_sent_at + frequency} against ({@code <=}) to select the sends due at
     * {@code now}.
     */
    public static OffsetDateTime dueBefore(OffsetDateTime now) {
        return now.plus(DUE_TOLERANCE);
    }
}

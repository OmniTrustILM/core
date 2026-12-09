package com.otilm.core.messaging.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import java.time.OffsetDateTime;
import java.util.Objects;
import lombok.Getter;
import lombok.Setter;
import lombok.ToString;

/**
 * Audit timestamps of the event and notification messages, left out of {@code equals}/{@code hashCode}.
 *
 * <p>
 * {@code eventTimestamp} is when the originating event was created, or the message itself when there is none. It
 * travels with the message; a message from a Core version without it gets the time it was read.
 *
 * <p>
 * {@code readTimestamp} is when a listener read the message from its queue.
 */
@Getter
@ToString
public abstract class AbstractMessage {

    private OffsetDateTime eventTimestamp;

    /**
     * Local to the listener that read the message, so it never goes on the wire: a message sent on after it was read
     * would otherwise hand its next listener the previous listener's read instant.
     */
    @JsonIgnore
    @Setter
    private OffsetDateTime readTimestamp;

    /** A message that does not stem from an event: its event timestamp is the instant it is created. */
    protected AbstractMessage() {
        this(null);
    }

    /**
     * A message that stems from an event created at {@code eventTimestamp}; without one, the instant it is created.
     */
    protected AbstractMessage(OffsetDateTime eventTimestamp) {
        this.eventTimestamp = Objects.requireNonNullElseGet(eventTimestamp, OffsetDateTime::now);
    }
}

package com.otilm.core.messaging.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import java.time.OffsetDateTime;
import java.util.Objects;
import lombok.Getter;
import lombok.Setter;
import lombok.ToString;

/**
 * Audit information carried by the JMS messages that extend it: the event and notification messages.
 *
 * <p>
 * {@code eventTimestamp} is the instant the event the message stems from was created: a message produced while handling
 * an event, such as a {@link NotificationMessage} raised by a trigger, carries the instant of that event, and every
 * other message the instant it was itself created. It travels with the message, and a listener reads the producer's
 * instant. A message published by a Core version without this field carries the instant it was read at.
 *
 * <p>
 * {@code readTimestamp} is the instant a listener read the message from its queue.
 *
 * <p>
 * Both fields are audit information, not part of what a message asks for: a subclass that defines
 * {@code equals}/{@code hashCode} leaves them out ({@code @EqualsAndHashCode(callSuper = false)}), so two messages
 * requesting the same work are equal whenever they were created or read.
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

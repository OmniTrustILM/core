package com.otilm.core.aop;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a method that processes a message read from a JMS queue. Before the method runs,
 * {@link MessageReadTimestampAspect} sets the read timestamp of every
 * {@link com.otilm.core.messaging.model.AbstractMessage} it receives to the current instant.
 */
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
public @interface ReadTimestamped {
}

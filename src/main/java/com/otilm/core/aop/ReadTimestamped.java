package com.otilm.core.aop;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a JMS message handler; {@link MessageReadTimestampAspect} sets the read timestamp of every
 * {@link com.otilm.core.messaging.model.AbstractMessage} argument before it runs.
 */
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
public @interface ReadTimestamped {
}

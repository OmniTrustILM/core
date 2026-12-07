package com.otilm.core.aop;

import com.otilm.core.messaging.model.AbstractMessage;
import java.time.OffsetDateTime;
import org.aspectj.lang.JoinPoint;
import org.aspectj.lang.annotation.Aspect;
import org.aspectj.lang.annotation.Before;
import org.springframework.stereotype.Component;

/**
 * Stamps {@link AbstractMessage#getReadTimestamp()} with the instant a {@link ReadTimestamped} method starts processing
 * a message read from its queue. The endpoint deserializes the message again for every retry attempt, so each attempt
 * carries its own read instant.
 */
@Aspect
@Component
public class MessageReadTimestampAspect {

    @Before("@annotation(com.otilm.core.aop.ReadTimestamped)")
    public void stampReadTimestamp(JoinPoint joinPoint) {
        OffsetDateTime readAt = OffsetDateTime.now();
        for (Object argument : joinPoint.getArgs()) {
            if (argument instanceof AbstractMessage message) {
                message.setReadTimestamp(readAt);
            }
        }
    }
}

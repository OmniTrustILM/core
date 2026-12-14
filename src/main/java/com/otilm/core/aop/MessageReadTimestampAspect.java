package com.otilm.core.aop;

import com.otilm.core.messaging.model.AbstractMessage;
import java.time.OffsetDateTime;
import org.aspectj.lang.JoinPoint;
import org.aspectj.lang.annotation.Aspect;
import org.aspectj.lang.annotation.Before;
import org.springframework.stereotype.Component;

/**
 * Sets {@link AbstractMessage#getReadTimestamp()} when a {@link ReadTimestamped} method starts. Each retry attempt gets
 * a freshly deserialized message, so each carries its own read time.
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

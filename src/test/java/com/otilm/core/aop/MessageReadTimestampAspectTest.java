package com.otilm.core.aop;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.events.IEventHandler;
import com.otilm.core.messaging.jms.listeners.EventListener;
import com.otilm.core.messaging.jms.listeners.MessageProcessor;
import com.otilm.core.messaging.model.EventMessage;
import com.otilm.core.util.AuthHelper;
import java.time.OffsetDateTime;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.aop.aspectj.annotation.AspectJProxyFactory;

import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(MockitoExtension.class)
class MessageReadTimestampAspectTest {

    @Mock
    private AuthHelper authHelper;

    @Test
    void stampsReadTime_beforeEventListenerProcessesMessage() throws Exception {
        // given
        var readTimeSeenByHandler = new AtomicReference<OffsetDateTime>();
        IEventHandler handler = eventMessage -> readTimeSeenByHandler.set(eventMessage.getReadTimestamp());
        var event = ResourceEvent.CERTIFICATE_EXPIRING;
        var listener = proxied(new EventListener(authHelper, Map.of(event.getCode(), handler)));
        var message = new EventMessage(event, Resource.CERTIFICATE, UUID.randomUUID(), null);
        var beforeProcessing = OffsetDateTime.now();

        // when
        listener.processMessage(message);

        // then
        assertThat(readTimeSeenByHandler.get()).isBetween(beforeProcessing, OffsetDateTime.now());
    }

    @Test
    void leavesReadTimeEmpty_whenMethodIsNotReadTimestamped() {
        // given
        var processor = new MessageFixture();
        var proxyFactory = new AspectJProxyFactory(processor);
        proxyFactory.setProxyTargetClass(true);
        proxyFactory.addAspect(new MessageReadTimestampAspect());
        MessageFixture proxy = proxyFactory.getProxy();
        var message = new EventMessage(ResourceEvent.CERTIFICATE_EXPIRING, Resource.CERTIFICATE, UUID.randomUUID(),
                null);

        // when
        proxy.processWithoutReadTimestamp(message);

        // then
        assertThat(message.getReadTimestamp()).isNull();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    static class MessageFixture {
        public void processWithoutReadTimestamp(EventMessage message) {
            // nothing to process: the test checks only what the aspect does to the message
        }
    }

    @SuppressWarnings("unchecked")
    private static MessageProcessor<EventMessage> proxied(EventListener listener) {
        var proxyFactory = new AspectJProxyFactory(listener);
        proxyFactory.addAspect(new MessageReadTimestampAspect());
        return (MessageProcessor<EventMessage>) proxyFactory.getProxy();
    }
}

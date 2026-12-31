package com.otilm.core.util;

import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.messaging.model.EventMessage;
import java.util.Arrays;
import java.util.List;
import org.springframework.jms.core.JmsTemplate;

import static org.mockito.Mockito.mockingDetails;

/** Reads what Core handed to the mocked {@link JmsTemplate} that the default test context sends through. */
public final class SentEvents {

    private SentEvents() {
    }

    public static List<EventMessage> of(ResourceEvent event, JmsTemplate mockedTemplate) {
        return mockingDetails(mockedTemplate)
                .getInvocations()
                .stream()
                .flatMap(call -> Arrays.stream(call.getArguments()))
                .filter(EventMessage.class::isInstance)
                .map(EventMessage.class::cast)
                .filter(message -> message.getEvent() == event)
                .toList();
    }
}

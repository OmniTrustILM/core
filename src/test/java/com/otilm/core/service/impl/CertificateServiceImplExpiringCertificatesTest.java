package com.otilm.core.service.impl;

import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.messaging.jms.producers.EventProducer;
import com.otilm.core.messaging.model.EventMessage;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CertificateServiceImplExpiringCertificatesTest {

    @Mock
    private CertificateRepository certificateRepository;
    @Mock
    private EventProducer eventProducer;

    private CertificateServiceImpl service;

    @BeforeEach
    void createService() {
        service = new CertificateServiceImpl();
        service.setCertificateRepository(certificateRepository);
        service.setEventProducer(eventProducer);
    }

    @Test
    void stampsEveryExpiringEventWithTheRunTimestamp_whenCertificatesAreExpiring() {
        // given
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();
        when(certificateRepository.findExpiringCertificatesWithoutRenewal()).thenReturn(List.of(first, second));
        var runTimestamp = OffsetDateTime.parse("2026-12-07T11:00:00Z");

        // when
        int handled = service.handleExpiringCertificates(runTimestamp);

        // then
        ArgumentCaptor<EventMessage> messages = ArgumentCaptor.forClass(EventMessage.class);
        verify(eventProducer, times(2)).produceMessage(messages.capture());
        assertThat(handled).isEqualTo(2);
        assertThat(messages.getAllValues()).allSatisfy(message -> {
            assertThat(message.getEvent()).isEqualTo(ResourceEvent.CERTIFICATE_EXPIRING);
            assertThat(message.getEventTimestamp()).isEqualTo(runTimestamp);
        });
        assertThat(messages.getAllValues().stream().map(EventMessage::getObjectUuid)).containsExactly(first, second);
    }
}

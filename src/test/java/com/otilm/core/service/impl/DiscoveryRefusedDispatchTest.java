package com.otilm.core.service.impl;

import com.otilm.api.model.client.discovery.DiscoveryDetailDto;
import com.otilm.api.model.core.discovery.DiscoveryStatus;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.dao.repository.DiscoveryRepository;
import com.otilm.core.exception.UnsupportedDiscoveryVersionException;
import com.otilm.core.messaging.jms.producers.EventProducer;
import com.otilm.core.service.handler.discovery.DiscoveryDetailReader;
import com.otilm.core.service.handler.discovery.DiscoveryProviderAdapterFactory;
import com.otilm.core.service.writer.DiscoveryWriter;
import java.util.Optional;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** A run whose connector speaks an interface version that Core cannot drive. */
@ExtendWith(MockitoExtension.class)
class DiscoveryRefusedDispatchTest {

    private static final UUID RUN = UUID.randomUUID();

    private final UnsupportedDiscoveryVersionException unsupportedVersion = new UnsupportedDiscoveryVersionException(
            "v9");

    @Mock
    private DiscoveryRepository discoveryRepository;

    @Mock
    private DiscoveryProviderAdapterFactory discoveryProviderAdapterFactory;

    @Mock
    private DiscoveryWriter discoveryWriter;

    @Mock
    private DiscoveryDetailReader detailReader;

    @Mock
    private EventProducer eventProducer;

    @InjectMocks
    private DiscoveryServiceImpl discoveryService;

    @BeforeEach
    void refuseTheConnectorsVersion() {
        when(discoveryRepository.findConnectorInterfaceUuid(RUN)).thenReturn(Optional.empty());
        when(discoveryProviderAdapterFactory.forConnectorInterface(null, RUN)).thenThrow(unsupportedVersion);
    }

    @Test
    void returnsTheFailedRunsDetail_whenTheDispatchIsRefused() {
        // given
        var failedDetail = new DiscoveryDetailDto();
        when(discoveryWriter.markDispatchRefused(eq(RUN), anyString())).thenReturn(true);
        when(detailReader.read(RUN)).thenReturn(Optional.of(failedDetail));

        // when
        DiscoveryDetailDto detail = discoveryService.runDiscovery(RUN, null);

        // then
        assertThat(detail).isSameAs(failedDetail);
    }

    @Test
    void returnsTheRefusal_whenTheRunIsDeletedBeforeItsDetailIsRead() {
        // given
        var refusalMessage = ArgumentCaptor.forClass(String.class);
        when(discoveryWriter.markDispatchRefused(eq(RUN), refusalMessage.capture())).thenReturn(true);
        when(detailReader.read(RUN)).thenReturn(Optional.empty());

        // when
        DiscoveryDetailDto detail = discoveryService.runDiscovery(RUN, null);

        // then
        assertThat(detail.getUuid()).isEqualTo(RUN.toString());
        assertThat(detail.getStatus()).isEqualTo(DiscoveryStatus.FAILED);
        assertThat(detail.getMessage()).isEqualTo(refusalMessage.getValue());
        verify(eventProducer)
                .produceMessage(argThat(message -> message.getEvent() == ResourceEvent.DISCOVERY_FINISHED));
    }

    @Test
    void sendsTheFinishedEvent_whenTheDetailCannotBeRead() {
        // given
        var unreadable = new IllegalStateException("counts unreadable");
        when(discoveryWriter.markDispatchRefused(eq(RUN), anyString())).thenReturn(true);
        when(detailReader.read(RUN)).thenThrow(unreadable);

        // when
        ThrowingCallable runDiscovery = () -> discoveryService.runDiscovery(RUN, null);

        // then
        assertThatThrownBy(runDiscovery).isSameAs(unreadable);
        verify(eventProducer)
                .produceMessage(argThat(message -> message.getEvent() == ResourceEvent.DISCOVERY_FINISHED
                        && message.getObjectUuid().equals(RUN)));
    }

    @Test
    void readsNoDetail_whenTheCallerOnlyStartsTheRun() throws Exception {
        // given
        when(discoveryWriter.markDispatchRefused(eq(RUN), anyString())).thenReturn(true);

        // when
        discoveryService.startDiscovery(RUN);

        // then
        verify(eventProducer).produceMessage(any());
        verifyNoInteractions(detailReader);
    }

    @Test
    void sendsNoEvent_whenTheRunIsGone() {
        // given
        when(discoveryWriter.markDispatchRefused(eq(RUN), anyString())).thenReturn(false);

        // when
        ThrowingCallable runDiscovery = () -> discoveryService.runDiscovery(RUN, null);

        // then
        assertThatThrownBy(runDiscovery).isSameAs(unsupportedVersion);
        verifyNoInteractions(eventProducer);
    }
}

package com.otilm.core.events.handlers;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.model.common.events.data.DiscoveryFinishedEventData;
import com.otilm.api.model.core.discovery.DiscoveryStatus;
import com.otilm.core.dao.entity.Discovery;
import com.otilm.core.dao.repository.DiscoveryRepository;
import com.otilm.core.dao.repository.workflows.TriggerAssociationRepository;
import com.otilm.core.evaluator.TriggerEvaluator;
import com.otilm.core.events.EventContext;
import com.otilm.core.events.data.DiscoveryResult;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.InstanceOfAssertFactories.type;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class DiscoveryFinishedEventHandlerTest {

    @Mock
    private DiscoveryRepository discoveryRepository;
    @Mock
    private TriggerEvaluator<Discovery> triggerEvaluator;
    @Mock
    private TriggerAssociationRepository triggerAssociationRepository;

    private DiscoveryFinishedEventHandler handler;

    @BeforeEach
    void createHandler() {
        handler = new DiscoveryFinishedEventHandler(discoveryRepository, triggerEvaluator);
        handler.setObjectMapper(new ObjectMapper());
        handler.setTriggerAssociationRepository(triggerAssociationRepository);
    }

    @Test
    void namesTheUserWhoRanTheDiscovery_whenBuildingTheFinishedEventData() throws Exception {
        // given
        var discovery = new Discovery();
        discovery.setUuid(UUID.randomUUID());
        discovery.setStatus(DiscoveryStatus.COMPLETED);
        when(discoveryRepository.findWithLockByUuid(discovery.getUuid())).thenReturn(Optional.of(discovery));
        var userWhoRanTheDiscovery = UUID.randomUUID();
        var eventMessage = DiscoveryFinishedEventHandler
                .constructEventMessage(discovery.getUuid(), userWhoRanTheDiscovery, null,
                        new DiscoveryResult(DiscoveryStatus.COMPLETED, "Discovery completed successfully."));

        // when
        EventContext<Discovery> context = handler.prepareContext(eventMessage);

        // then
        assertThat(context.getResourceObjectsEventData())
                .singleElement()
                .asInstanceOf(type(DiscoveryFinishedEventData.class))
                .extracting(DiscoveryFinishedEventData::getDiscoveryUserUuid)
                .isEqualTo(userWhoRanTheDiscovery);
    }
}

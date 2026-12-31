package com.otilm.core.integration.discovery;

import com.otilm.api.model.client.discovery.DiscoveryDetailDto;
import com.otilm.api.model.core.discovery.DiscoveryStatus;
import com.otilm.core.dao.entity.Discovery;
import com.otilm.core.dao.repository.DiscoveryRepository;
import com.otilm.core.service.handler.discovery.DiscoveryDetailReader;
import com.otilm.core.service.writer.DiscoveryWriter;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;

class DiscoveryDetailReaderITest extends BaseSpringBootTest {

    @Autowired
    private DiscoveryDetailReader detailReader;

    @Autowired
    private DiscoveryWriter discoveryWriter;

    @Autowired
    private DiscoveryRepository discoveryRepository;

    @Autowired
    private PlatformTransactionManager transactionManager;

    private UUID runUuid;

    @BeforeEach
    void createRun() {
        Discovery run = new Discovery();
        run.setName("detail-reader");
        run.setKind("IP");
        run.setStatus(DiscoveryStatus.IN_PROGRESS);
        run.setConnectorStatus(DiscoveryStatus.IN_PROGRESS);
        run.setConnectorUuid(UUID.randomUUID());
        runUuid = discoveryRepository.save(run).getUuid();
    }

    @Test
    void readsTheWrittenState_whenTheCallersScopeLoadedTheRunBefore() {
        // given
        var notSupported = new TransactionTemplate(transactionManager);
        notSupported.setPropagationBehavior(TransactionDefinition.PROPAGATION_NOT_SUPPORTED);

        // when
        Optional<DiscoveryDetailDto> detail = notSupported.execute(status -> {
            discoveryRepository.findByUuid(runUuid);
            discoveryWriter.markDispatchRefused(runUuid, "refused");
            return detailReader.read(runUuid);
        });

        // then
        assertThat(detail).hasValueSatisfying(read -> {
            assertThat(read.getStatus()).isEqualTo(DiscoveryStatus.FAILED);
            assertThat(read.getMessage()).isEqualTo("refused");
        });
    }

    @Test
    void readsNothing_whenTheRunIsUnknown() {
        // given
        UUID unknownRun = UUID.randomUUID();

        // when
        Optional<DiscoveryDetailDto> detail = detailReader.read(unknownRun);

        // then
        assertThat(detail).isEmpty();
    }
}

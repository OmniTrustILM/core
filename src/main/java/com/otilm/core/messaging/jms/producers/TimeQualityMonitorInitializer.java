package com.otilm.core.messaging.jms.producers;

import com.otilm.core.dao.repository.signing.TimeQualityConfigurationRepository;
import com.otilm.core.messaging.model.TimeQualityConfigChangedEvent;
import lombok.AllArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

@Component
@ConditionalOnProperty(name = "messaging.time-quality.enabled", havingValue = "true")
@AllArgsConstructor
@Slf4j
public class TimeQualityMonitorInitializer {

    private final TimeQualityConfigurationRepository timeQualityConfigurationRepository;
    private final TimeQualityConfigurationProducer timeQualityConfigurationProducer;

    @EventListener(ApplicationReadyEvent.class)
    public void onApplicationReady() {
        log.info("Broadcasting initial time quality configuration snapshot to Monitor");
        timeQualityConfigurationProducer.publishSnapshot(timeQualityConfigurationRepository.findAll(), null);
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true,
            classes = TimeQualityConfigChangedEvent.class)
    public void onConfigChanged() {
        timeQualityConfigurationProducer.publishSnapshot(timeQualityConfigurationRepository.findAll(), null);
    }
}

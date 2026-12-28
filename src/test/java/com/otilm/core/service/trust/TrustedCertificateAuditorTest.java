package com.otilm.core.service.trust;

import com.otilm.api.model.core.logging.enums.AuditLogOutput;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.api.model.core.settings.SettingsDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.api.model.core.settings.logging.AuditLoggingSettingsDto;
import com.otilm.api.model.core.settings.logging.LoggingSettingsDto;
import com.otilm.core.events.transaction.AfterCommitFixtures;
import com.otilm.core.messaging.jms.producers.AuditLogsProducer;
import com.otilm.core.settings.SettingsCache;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionSynchronizationUtils;

import static org.junit.jupiter.api.Named.named;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

@ExtendWith(MockitoExtension.class)
class TrustedCertificateAuditorTest {

    @Mock
    private AuditLogsProducer auditLogsProducer;

    private TrustedCertificateAuditor auditor;
    private SettingsDto previousLoggingSettings;

    @BeforeEach
    void openATransactionThatAuditsToTheDatabase() {
        auditor = new TrustedCertificateAuditor(auditLogsProducer, AfterCommitFixtures.afterCommit());
        previousLoggingSettings = SettingsCache.getSettings(SettingsSection.LOGGING);
        new SettingsCache().cacheSettings(SettingsSection.LOGGING, auditLogsToTheDatabase());
        TransactionSynchronizationManager.initSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(true);
    }

    @AfterEach
    @SuppressWarnings("unchecked")
    void closeTheTransactionAndRestoreLoggingSettings() {
        TransactionSynchronizationManager.clear();
        Map<SettingsSection, SettingsDto> cache = (Map<SettingsSection, SettingsDto>) ReflectionTestUtils
                .getField(SettingsCache.class, "cache");
        if (previousLoggingSettings == null) {
            cache.remove(SettingsSection.LOGGING);
        } else {
            cache.put(SettingsSection.LOGGING, previousLoggingSettings);
        }
    }

    @ParameterizedTest
    @MethodSource("records")
    void sendsTheRecordOnlyOnceTheTransactionCommits(Consumer<TrustedCertificateAuditor> sendRecord) {
        // given
        sendRecord.accept(auditor);
        verifyNoInteractions(auditLogsProducer);

        // when
        TransactionSynchronizationUtils.triggerAfterCommit();

        // then
        verify(auditLogsProducer).produceMessage(any());
    }

    @ParameterizedTest
    @MethodSource("records")
    void sendsNothing_whenTheTransactionRollsBack(Consumer<TrustedCertificateAuditor> sendRecord) {
        // given
        sendRecord.accept(auditor);

        // when
        TransactionSynchronizationUtils.triggerAfterCompletion(TransactionSynchronization.STATUS_ROLLED_BACK);

        // then
        verifyNoInteractions(auditLogsProducer);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Named<Consumer<TrustedCertificateAuditor>>> records() {
        return Stream
                .of(named("change by the caller",
                        auditor -> auditor
                                .recordAfterCommit(Operation.UPDATE, UUID.randomUUID(), "Trusted for validation")),
                        named("import by Core", auditor -> auditor
                                .recordImportAfterCommit(Operation.CREATE, UUID.randomUUID(), "Imported")));
    }

    private static LoggingSettingsDto auditLogsToTheDatabase() {
        AuditLoggingSettingsDto auditLogs = new AuditLoggingSettingsDto();
        auditLogs.setOutput(AuditLogOutput.DATABASE);
        auditLogs.setLogAllModules(true);
        auditLogs.setLogAllResources(true);
        LoggingSettingsDto settings = new LoggingSettingsDto();
        settings.setAuditLogs(auditLogs);
        return settings;
    }
}

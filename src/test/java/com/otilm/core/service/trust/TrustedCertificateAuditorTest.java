package com.otilm.core.service.trust;

import com.otilm.api.model.core.logging.enums.AuditLogOutput;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.api.model.core.settings.SettingsDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.api.model.core.settings.logging.AuditLoggingSettingsDto;
import com.otilm.api.model.core.settings.logging.LoggingSettingsDto;
import com.otilm.core.messaging.jms.producers.AuditLogsProducer;
import com.otilm.core.settings.SettingsCache;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionSynchronizationUtils;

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
        auditor = new TrustedCertificateAuditor(auditLogsProducer);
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

    @Test
    void sendsTheRecord_whenTheTransactionCommits() {
        // given
        auditor.recordAfterCommit(Operation.UPDATE, UUID.randomUUID(), "Trusted for validation");

        // when
        TransactionSynchronizationUtils.triggerAfterCommit();

        // then
        verify(auditLogsProducer).produceMessage(any());
    }

    @Test
    void sendsNothing_whenTheTransactionRollsBack() {
        // given
        auditor.recordAfterCommit(Operation.UPDATE, UUID.randomUUID(), "Trusted for validation");

        // when
        TransactionSynchronizationUtils.triggerAfterCompletion(TransactionSynchronization.STATUS_ROLLED_BACK);

        // then
        verifyNoInteractions(auditLogsProducer);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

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

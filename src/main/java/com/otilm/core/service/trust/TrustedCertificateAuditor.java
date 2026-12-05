package com.otilm.core.service.trust;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.logging.enums.AuditLogOutput;
import com.otilm.api.model.core.logging.enums.Module;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.api.model.core.logging.enums.OperationResult;
import com.otilm.api.model.core.logging.records.LogRecord;
import com.otilm.api.model.core.logging.records.ResourceObjectIdentity;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.api.model.core.settings.logging.LoggingSettingsDto;
import com.otilm.core.logging.LoggerWrapper;
import com.otilm.core.logging.LoggingHelper;
import com.otilm.core.messaging.jms.producers.AuditLogsProducer;
import com.otilm.core.messaging.model.AuditLogMessage;
import com.otilm.core.settings.SettingsCache;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * Audit records for trust changes no audited endpoint makes: an import by the comparison with the platform, which is
 * Core's own change whichever thread runs it, and a validation purpose set through the deprecated certificate update,
 * under its caller. Each is sent once its transaction commits, so a change that rolls back is never recorded, and
 * follows the audit output and filter settings like any other record.
 */
@Component
@RequiredArgsConstructor
public class TrustedCertificateAuditor {

    private static final LoggerWrapper logger = new LoggerWrapper(TrustedCertificateAuditor.class, Module.CORE,
            Resource.TRUSTED_CERTIFICATE);

    private final AuditLogsProducer auditLogsProducer;

    /** Sends the record under the caller once the caller's transaction commits. */
    public void recordAfterCommit(Operation operation, UUID trustUuid, String message) {
        afterCommit(() -> writeAuditRecord(operation, trustUuid, message));
    }

    /** Sends the record of an import under Core's own actor once the import's transaction commits. */
    public void recordImportAfterCommit(Operation operation, UUID trustUuid, String message) {
        afterCommit(() -> recordAsCore(operation, trustUuid, message));
    }

    private static void afterCommit(Runnable send) {
        if (!TransactionSynchronizationManager.isActualTransactionActive()) {
            send.run();
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                send.run();
            }
        });
    }

    private void recordAsCore(Operation operation, UUID trustUuid, String message) {
        Map<String, String> caller = LoggingHelper.snapshotActorInfo();
        LoggingHelper.clearActorInfo();
        try {
            writeAuditRecord(operation, trustUuid, message);
        } finally {
            LoggingHelper.restoreActorInfo(caller);
        }
    }

    private void writeAuditRecord(Operation operation, UUID trustUuid, String message) {
        if (logger.isLogFiltered(true, Module.CORE, Resource.TRUSTED_CERTIFICATE, null)) {
            return;
        }
        List<ResourceObjectIdentity> trustedCertificate = List.of(new ResourceObjectIdentity(null, trustUuid));
        LogRecord logRecord = logger
                .buildLogRecord(true, Module.CORE, Resource.TRUSTED_CERTIFICATE, trustedCertificate, operation,
                        OperationResult.SUCCESS, null, message, null);
        LoggingSettingsDto loggingSettings = SettingsCache.getSettings(SettingsSection.LOGGING);
        AuditLogOutput output = loggingSettings == null ? null : loggingSettings.getAuditLogs().getOutput();
        auditLogsProducer.produceMessage(new AuditLogMessage(logRecord, output));
    }
}

package com.otilm.core.service.impl;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateEvent;
import com.otilm.api.model.core.certificate.CertificateEventHistoryDto;
import com.otilm.api.model.core.certificate.CertificateEventStatus;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateEventHistory;
import com.otilm.core.dao.repository.CertificateEventHistoryRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.events.transaction.UpdateCertificateHistoryEvent;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CertificateEventHistoryExternalService;
import com.otilm.core.service.CertificateEventHistoryInternalService;
import com.otilm.core.util.MetaDefinitions;
import java.util.HashMap;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.transaction.support.TransactionTemplate;

@Service
@Transactional
public class CertificateEventHistoryServiceImpl
        implements
            CertificateEventHistoryExternalService,
            CertificateEventHistoryInternalService {

    private static final Logger logger = LoggerFactory.getLogger(CertificateEventHistoryServiceImpl.class);

    private CertificateRepository certificateRepository;
    private CertificateEventHistoryRepository certificateEventHistoryRepository;
    private TransactionTemplate newTransaction;

    @Autowired
    public void setCertificateRepository(CertificateRepository certificateRepository) {
        this.certificateRepository = certificateRepository;
    }

    @Autowired
    public void setCertificateEventHistoryRepository(
            CertificateEventHistoryRepository certificateEventHistoryRepository) {
        this.certificateEventHistoryRepository = certificateEventHistoryRepository;
    }

    @Autowired
    public void setTransactionManager(PlatformTransactionManager transactionManager) {
        newTransaction = new TransactionTemplate(transactionManager);
        newTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    @Override
    @Transactional(readOnly = true)
    public boolean hasCompletedIssuance(UUID certificateUuid, String raProfileName) {
        return certificateEventHistoryRepository
                .hasCompletedIssuance(certificateUuid, ISSUED_USING_RA_PROFILE + raProfileName);
    }

    @Override
    public void addEventHistory(UUID certificateUuid, CertificateEvent event, CertificateEventStatus status,
            String message, HashMap<String, Object> additionalInformation) {
        addEventHistory(certificateUuid, event, status, message, MetaDefinitions.serialize(additionalInformation));
    }

    @Override
    public void addEventHistory(UUID certificateUuid, CertificateEvent event, CertificateEventStatus status,
            String message, String additionalInformation) {
        CertificateEventHistory history = new CertificateEventHistory();
        history.setEvent(event);
        history.setCertificateUuid(certificateUuid);
        history.setStatus(status);
        history.setAdditionalInformation(additionalInformation);
        history.setMessage(message);
        certificateEventHistoryRepository.save(history);
    }

    @Override
    public void addEventHistorySurvivingRollback(UUID certificateUuid, CertificateEvent event,
            CertificateEventStatus status, String message, String additionalInformation) {
        boolean recorded = Boolean.TRUE.equals(newTransaction.execute(transaction -> {
            if (!certificateRepository.existsById(certificateUuid)) {
                return false;
            }
            addEventHistory(certificateUuid, event, status, message, additionalInformation);
            return true;
        }));
        if (!recorded) {
            // The caller's transaction created the certificate and has not committed it, so a separate transaction
            // cannot reference it.
            addEventHistory(certificateUuid, event, status, message, additionalInformation);
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DETAIL)
    public List<CertificateEventHistoryDto> getCertificateEventHistory(SecuredUUID uuid) throws NotFoundException {
        Certificate certificate = certificateRepository
                .findByUuid(uuid.getValue())
                .orElseThrow(() -> new NotFoundException(Certificate.class, uuid));
        return certificateEventHistoryRepository
                .findByCertificateOrderByCreatedDesc(certificate)
                .stream()
                .map(CertificateEventHistory::mapToDto)
                .toList();
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW, isolation = Isolation.DEFAULT)
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void handleUpdateCertificateHistoryEvent(UpdateCertificateHistoryEvent event) {
        logger.debug("UpdateCertificateHistoryEvent event handled. Certificate UUID: {}", event.certificateUuid());
        addEventHistory(event.certificateUuid(), event.certificateEvent(), event.eventStatus(), event.message(),
                event.detail());
    }

}

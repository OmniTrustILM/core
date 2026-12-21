package com.otilm.core.service.handler;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateEvent;
import com.otilm.api.model.core.certificate.CertificateEventStatus;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.Discovery;
import com.otilm.core.dao.entity.DiscoveryCertificate;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CryptographicKeyRepository;
import com.otilm.core.dao.repository.DiscoveryCertificateRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.events.handlers.discovery.DiscoveryFailureReason;
import com.otilm.core.events.handlers.discovery.DiscoverySource;
import com.otilm.core.events.transaction.CertificateValidationEvent;
import com.otilm.core.events.transaction.TransactionHandler;
import com.otilm.core.messaging.jms.producers.ValidationProducer;
import com.otilm.core.messaging.model.ValidationMessage;
import com.otilm.core.service.CertificateEventHistoryInternalService;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.ComplianceInternalService;
import com.otilm.core.service.CryptographicKeyInternalService;
import com.otilm.core.service.handler.discovery.CertificateStagingData;
import com.otilm.core.service.handler.discovery.StagedMetadata;
import com.otilm.core.service.writer.DiscoveryWriter;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.KeySizeUtil;
import com.otilm.core.util.MetaDefinitions;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.transaction.interceptor.TransactionAspectSupport;

@Service
public class CertificateHandler {

    private static final Logger logger = LoggerFactory.getLogger(CertificateHandler.class);

    private int validationBatchSize;

    private CertificateTypeHandlerRegistry typeHandlerRegistry;
    private AttributeEngine attributeEngine;
    private ValidationProducer validationProducer;

    private ComplianceInternalService complianceService;
    private CertificateInternalService certificateService;
    private CertificateEventHistoryInternalService certificateEventHistoryService;
    private CryptographicKeyInternalService cryptographicKeyService;

    private CertificateRepository certificateRepository;
    private CryptographicKeyRepository cryptographicKeyRepository;
    private X509CertificateRepository x509CertificateRepository;
    private DiscoveryCertificateRepository discoveryCertificateRepository;
    private DiscoveryWriter discoveryWriter;
    private TransactionHandler transactionHandler;

    @Autowired
    public void setCryptographicKeyRepository(CryptographicKeyRepository cryptographicKeyRepository) {
        this.cryptographicKeyRepository = cryptographicKeyRepository;
    }

    @Autowired
    public void setDiscoveryWriter(DiscoveryWriter discoveryWriter) {
        this.discoveryWriter = discoveryWriter;
    }

    @Autowired
    public void setTransactionHandler(TransactionHandler transactionHandler) {
        this.transactionHandler = transactionHandler;
    }

    @Autowired
    public void setTypeHandlerRegistry(CertificateTypeHandlerRegistry typeHandlerRegistry) {
        this.typeHandlerRegistry = typeHandlerRegistry;
    }

    @Autowired
    public void setAttributeEngine(AttributeEngine attributeEngine) {
        this.attributeEngine = attributeEngine;
    }

    @Autowired
    public void setValidationProducer(ValidationProducer validationProducer) {
        this.validationProducer = validationProducer;
    }

    @Value("${certificate.validation.batch-size:10}")
    public void setValidationBatchSize(int validationBatchSize) {
        if (validationBatchSize <= 0) {
            throw new IllegalArgumentException("validationBatchSize must be positive");
        }
        this.validationBatchSize = validationBatchSize;
    }

    @Autowired
    public void setComplianceService(ComplianceInternalService complianceService) {
        this.complianceService = complianceService;
    }

    @Autowired
    public void setCertificateService(CertificateInternalService certificateService) {
        this.certificateService = certificateService;
    }

    @Autowired
    public void setCertificateEventHistoryService(
            CertificateEventHistoryInternalService certificateEventHistoryService) {
        this.certificateEventHistoryService = certificateEventHistoryService;
    }

    @Autowired
    public void setCertificateRepository(CertificateRepository certificateRepository) {
        this.certificateRepository = certificateRepository;
    }

    @Autowired
    public void setX509CertificateRepository(X509CertificateRepository x509CertificateRepository) {
        this.x509CertificateRepository = x509CertificateRepository;
    }

    @Autowired
    public void setDiscoveryCertificateRepository(DiscoveryCertificateRepository discoveryCertificateRepository) {
        this.discoveryCertificateRepository = discoveryCertificateRepository;
    }

    @Autowired
    public void setCryptographicKeyInternalService(CryptographicKeyInternalService cryptographicKeyService) {
        this.cryptographicKeyService = cryptographicKeyService;
    }

    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void validate(Certificate certificate) {
        if (CertificateUtil.isValidationEnabled(certificate, null)) {
            certificateService.validate(certificate);
        }

        try {
            if (certificate.getRaProfileUuid() != null) {
                complianceService.checkResourceObjectComplianceAsSystem(Resource.CERTIFICATE, certificate.getUuid());
            }
        } catch (Exception e) {
            logger
                    .error("Error when checking compliance of certificate {}: {}", certificate.toStringShort(),
                            e.getMessage());
        }
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW, isolation = Isolation.DEFAULT)
    public void updateMetadataDefinition(List<MetadataAttribute> metadataAttributes,
            Map<String, Set<AttributeContent>> metadataContentsMapping, UUID connectorUuid, String connectorName) {
        logger
                .debug("Updating {} discovery certificate metadata definitions for connector {}",
                        metadataAttributes.size(), connectorName);
        List<MetadataAttribute> orderedAttributes = metadataAttributes
                .stream()
                .sorted(AttributeEngine.METADATA_WRITE_ORDER)
                .toList();
        for (MetadataAttribute metadataAttribute : orderedAttributes) {
            try {
                AttributeDefinition attributeDefinition = attributeEngine
                        .updateMetadataAttributeDefinition(metadataAttribute, connectorUuid);
                attributeEngine
                        .registerAttributeContentItems(attributeDefinition,
                                metadataContentsMapping.get(metadataAttribute.getUuid()));
            } catch (AttributeException e) {
                logger
                        .error("Unable to update discovery certificate metadata definition with UUID {} and name {} for discovery connector {}. Message: {}",
                                metadataAttribute.getUuid(), metadataAttribute.getName(), connectorName, e.getMessage(),
                                e);
            }
        }
    }

    /**
     * Stages a batch of discovered certificates, the single entry point for both discovery generations. {@code
     * REQUIRED} so it joins whichever caller's transaction is active: v1's own per-batch transaction, or v2's ingestor
     * transaction so staged rows commit together with the cursor advance.
     *
     * @param refsDedupeWithinRun true only for v2: the certificate's {@code ref} is the connector's per-occurrence key,
     * stored as {@code uniqueRef} and enforced by the run's unique index. A v1 provider uuid names the certificate
     * itself, so it is not stored.
     * @return the shaped reason for each certificate that could not be staged, named by kind rather than by which
     * certificate hit it — v2 files these in the run's message log, where the same reason across a whole run aggregates
     * onto one entry and the certificate that hit it is already in the log above. v1 discards them.
     */
    @Transactional
    public List<String> stageDiscoveredCertificates(String batch, Discovery discovery,
            List<CertificateStagingData> discoveredCertificates, boolean refsDedupeWithinRun) {
        List<String> failures = new ArrayList<>();
        for (CertificateStagingData certificate : discoveredCertificates) {
            DiscoveryCertificate discoveryCertificate = null;
            try {
                CertificateTypeHandler handler = typeHandlerRegistry.require(certificate.type().getCode());
                ParsedCertificate parsed = handler.readCertificateForStorage(certificate.content());
                String fingerprint = parsed.properties().fingerprint();
                Certificate existingCertificate = certificateRepository.findByFingerprint(fingerprint).orElse(null);

                // Stamped through the type handler so X.509 and CVC rows get their fields the same way. X.509 stamping
                // reads optional extensions defensively, so it cannot fail where building only the DN would not.
                Certificate source = existingCertificate != null
                        ? existingCertificate
                        : handler.stampIssued(handler.newCertificate(), parsed);
                discoveryCertificate = CertificateUtil
                        .prepareDiscoveryCertificate(source, parsed.properties().identifier());
                discoveryCertificate.setCertificateType(handler.typeCode());
                discoveryCertificate.setDiscovery(discovery);
                discoveryCertificate.setNewlyDiscovered(existingCertificate == null);
                StagedMetadata.Sealed stagedMeta = StagedMetadata.seal(certificate.meta());
                discoveryCertificate.setMeta(stagedMeta.meta());
                discoveryCertificate.setProtectedMeta(stagedMeta.protectedMeta());
                if (refsDedupeWithinRun) {
                    discoveryCertificate.setUniqueRef(certificate.ref());
                    // The v2 path alone carries these; see DiscoveryCertificate#sequence for what a v1 row gets.
                    discoveryCertificate.setSequence(certificate.sequence());
                    discoveryCertificate.setDiscoveredAt(certificate.discoveredAt());
                }

                if (existingCertificate == null) {
                    discoveryCertificate
                            .setCertificateContent(certificateService
                                    .checkAddCertificateContent(fingerprint, handler.contentToStore(parsed)));
                } else {
                    discoveryCertificate.setCertificateContent(existingCertificate.getCertificateContent());
                    updateDiscoveredCertificate(DiscoverySource.of(discovery), existingCertificate, certificate.meta());
                    discoveryCertificate.setProcessed(true);
                }

                discoveryCertificateRepository.save(discoveryCertificate);
            } catch (Exception e) {
                String identifier = discoveryCertificate == null
                        ? certificate.ref()
                        : discoveryCertificate.getCommonName();
                logger
                        .error("Unable to create discovery certificate {} in batch {} for discovery {}. Message: {}",
                                identifier, batch, discovery.getName(), e.getMessage(), e);
                failures.add(DiscoveryFailureReason.shape(e));
            }
        }
        return failures;
    }

    /**
     * Called after {@link #stageDiscoveredCertificates} returns: reporting from inside that transaction cost a second
     * pooled connection per batch and held the discovery row's write lock, serialising the batches on it.
     * <p>
     * Failures are swallowed -- progress is cosmetic, and letting one out would have the caller log the batch as
     * failed. Addressed by identifier, not by saving the detached instance every batch holds a copy of.
     */
    public void reportDownloadProgress(Discovery discovery) {
        try {
            Long currentCount = discoveryCertificateRepository.countByDiscovery(discovery);
            String progress = String
                    .format("Downloaded %d %% of discovered certificates from provider (%d / %d)",
                            (int) ((currentCount / (double) discovery.getConnectorTotalCertificatesDiscovered()) * 100),
                            currentCount, discovery.getConnectorTotalCertificatesDiscovered());
            transactionHandler
                    .runInNewTransaction(() -> discoveryWriter.updateProgressMessage(discovery.getUuid(), progress));
        } catch (Exception e) {
            logger
                    .error("Unable to report download progress of discovery {}. Message: {}", discovery.getName(),
                            e.getMessage(), e);
        }
    }

    /**
     * @return true if the key was associated with the certificates, false if the upload was skipped because no
     * committed certificate backs the given UUIDs (see {@link #uploadKeyInternal}). Callers use the result to keep the
     * discovery status visible when key association could not complete.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW, isolation = Isolation.DEFAULT,
            rollbackFor = NoSuchAlgorithmException.class)
    public boolean uploadDiscoveredCertificateKey(PublicKey publicKey, List<UUID> certificateUuids)
            throws NoSuchAlgorithmException {
        UUID keyUuid = uploadKeyInternal(publicKey, certificateUuids, "certKey_");
        if (keyUuid == null) {
            return false;
        }
        if (!lockKeyThenCertificates(keyUuid, certificateUuids)) {
            // Nothing is left to bind, so the key created for it is not kept
            TransactionAspectSupport.currentTransactionStatus().setRollbackOnly();
            return false;
        }
        certificateRepository.setKeyUuid(keyUuid, certificateUuids);
        return true;
    }

    /**
     * @return true if the alternative key was associated with the certificates, false if the upload was skipped because
     * no committed certificate backs the given UUIDs.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW, isolation = Isolation.DEFAULT,
            rollbackFor = NoSuchAlgorithmException.class)
    public boolean uploadDiscoveredCertificateAltKey(PublicKey publicKey, List<UUID> certificateUuids)
            throws NoSuchAlgorithmException {
        UUID keyUuid = uploadKeyInternal(publicKey, certificateUuids, "altCertKey_");
        if (keyUuid == null) {
            return false;
        }
        if (!lockKeyThenCertificates(keyUuid, certificateUuids)) {
            // Nothing is left to bind, so the key created for it is not kept
            TransactionAspectSupport.currentTransactionStatus().setRollbackOnly();
            return false;
        }
        x509CertificateRepository.setAltKeyUuidAndHybridCertificate(keyUuid, certificateUuids);
        return true;
    }

    /**
     * Locks the key, then the certificates in UUID order, before the statement that binds them to it: a deletion of the
     * key locks the key before the certificates bound to it, and other writers of several certificates lock them in
     * UUID order.
     *
     * @return false when the key or all the certificates were deleted meanwhile, so nothing can be bound
     */
    private boolean lockKeyThenCertificates(UUID keyUuid, List<UUID> certificateUuids) {
        if (cryptographicKeyRepository.lockSharedByUuid(keyUuid).isEmpty()) {
            logger
                    .warn("Key {} was deleted before discovered certificates {} could be bound to it", keyUuid,
                            certificateUuids);
            return false;
        }
        if (certificateRepository.lockInUuidOrder(certificateUuids).isEmpty()) {
            logger
                    .warn("Discovered certificates {} were deleted before key {} could be bound to them",
                            certificateUuids, keyUuid);
            return false;
        }
        return true;
    }

    private UUID uploadKeyInternal(PublicKey publicKey, List<UUID> certificateUuids, String namePrefix)
            throws NoSuchAlgorithmException {
        String fingerprint = CertificateUtil
                .getThumbprint(
                        Base64.getEncoder().encodeToString(publicKey.getEncoded()).getBytes(StandardCharsets.UTF_8));

        // The key can only be associated with committed certificate rows. A null result means none of
        // certificateUuids resolves to a committed certificate (the per-certificate transaction that queued this
        // key rolled back before commit), so there is nothing to associate the key with. Skip regardless of
        // whether a key already exists for this fingerprint, so the skipped association still surfaces in the
        // discovery status rather than looking clean on the shared-key path.
        Certificate firstCertificate = certificateRepository.findFirstByUuidIn(certificateUuids);
        if (firstCertificate == null) {
            logger
                    .warn("No committed certificate found for key with fingerprint {} among UUIDs {}; skipping key upload. The certificate(s) were likely lost to a rolled-back transaction during discovery post-processing.",
                            fingerprint, certificateUuids);
            return null;
        }

        UUID keyUuid = cryptographicKeyService.findKeyByFingerprint(fingerprint);
        if (keyUuid == null) {
            String keyName = namePrefix
                    + Objects.requireNonNullElse(firstCertificate.getCommonName(), firstCertificate.getSerialNumber());
            keyUuid = cryptographicKeyService
                    .uploadCertificatePublicKey(keyName, publicKey, KeySizeUtil.getKeyLength(publicKey), fingerprint);
        }
        return keyUuid;
    }

    @Transactional
    public void updateDiscoveredCertificate(DiscoverySource source, Certificate certificate,
            List<MetadataAttribute> metadata) {
        try {
            attributeEngine
                    .updateMetadataAttributes(metadata,
                            ObjectAttributeContentInfo
                                    .builder(Resource.CERTIFICATE, certificate.getUuid())
                                    .connector(source.connectorUuid())
                                    .source(Resource.DISCOVERY, source.discoveryUuid())
                                    .sourceName(source.discoveryName())
                                    .build());
        } catch (AttributeException e) {
            logger.error("Could not update metadata for discovery certificate {}.", certificate.getUuid());
        }
        Map<String, Object> additionalInfo = new HashMap<>();
        additionalInfo.put("Discovery Name", source.discoveryName());
        additionalInfo.put("Discovery UUID", source.discoveryUuid());
        additionalInfo.put("Discovery Connector Name", source.connectorName());
        additionalInfo.put("Discovery Kind", source.discoveryKind());
        certificateEventHistoryService
                .addEventHistory(certificate.getUuid(), CertificateEvent.DISCOVERY, CertificateEventStatus.SUCCESS,
                        "Discovered from Connector: " + source.connectorName() + " via discovery: "
                                + source.discoveryName(),
                        MetaDefinitions.serialize(additionalInfo));
    }

    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void handleCertificateValidationEvent(CertificateValidationEvent event) {
        List<UUID> uuids = event.certificateUuids();
        int size = uuids.size();
        for (int i = 0; i < size; i += validationBatchSize) {
            List<UUID> batch = uuids.subList(i, Math.min(i + validationBatchSize, size));
            validationProducer
                    .produceMessage(new ValidationMessage(Resource.CERTIFICATE, batch, event.discoveryUuid(),
                            event.discoveryName(), event.locationUuid(), event.locationName()));
        }
    }
}

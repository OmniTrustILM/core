package com.otilm.core.service.impl;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.common.enums.IPlatformEnum;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateOperation;
import com.otilm.api.model.core.compliance.ComplianceRuleStatus;
import com.otilm.api.model.core.compliance.ComplianceStatus;
import com.otilm.api.model.core.compliance.v2.ComplianceCheckResultDto;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.ComplianceProfile;
import com.otilm.core.dao.entity.ComplianceProfileAssociation;
import com.otilm.core.dao.entity.ComplianceSubject;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.Secret;
import com.otilm.core.dao.entity.TokenProfile;
import com.otilm.core.dao.entity.VaultProfile;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRepository.IssuanceRequest;
import com.otilm.core.dao.repository.CertificateRequestRepository;
import com.otilm.core.dao.repository.ComplianceInternalRuleRepository;
import com.otilm.core.dao.repository.ComplianceProfileAssociationRepository;
import com.otilm.core.dao.repository.ComplianceProfileRepository;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.dao.repository.CryptographicKeyRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.SecretRepository;
import com.otilm.core.dao.repository.TokenProfileRepository;
import com.otilm.core.dao.repository.VaultProfileRepository;
import com.otilm.core.evaluator.CertificateTriggerEvaluator;
import com.otilm.core.evaluator.TriggerEvaluator;
import com.otilm.core.messaging.jms.producers.EventProducer;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.compliance.ComplianceCheckContext;
import com.otilm.core.model.compliance.ComplianceProfileFailures;
import com.otilm.core.model.compliance.ComplianceResultDto;
import com.otilm.core.model.compliance.ComplianceResultProviderRulesDto;
import com.otilm.core.model.compliance.ComplianceResultRulesDto;
import com.otilm.core.model.compliance.ComplianceRulesGroupsBatchDto;
import com.otilm.core.security.authz.AnyPrincipalEndpoint;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.ExternalAuthorizationDynamic;
import com.otilm.core.security.authz.SecuredResource;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.ComplianceExternalService;
import com.otilm.core.service.ComplianceInternalService;
import com.otilm.core.service.handler.ComplianceProfileRuleHandler;
import com.otilm.core.service.handler.ComplianceSubjectHandler;
import com.otilm.core.service.handler.LegacyComplianceFailures;
import com.otilm.core.service.writer.ComplianceSubjectWriter;
import jakarta.persistence.EntityManager;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional
public class ComplianceServiceImpl implements ComplianceExternalService, ComplianceInternalService {

    private static final Logger logger = LoggerFactory.getLogger(ComplianceServiceImpl.class);
    private static final String COMPLIANCE_CHECK_VALIDATION_INVALID_RESOURCE_MESSAGE = "Cannot check compliance for resource %s. Resource does not support compliance check";

    private ConnectorApiFactory connectorApiFactory;

    private ComplianceProfileRepository complianceProfileRepository;
    private ComplianceProfileAssociationRepository complianceProfileAssociationRepository;
    private ComplianceInternalRuleRepository internalRuleRepository;

    private CertificateRepository certificateRepository;
    private CertificateRequestRepository certificateRequestRepository;
    private CryptographicKeyRepository cryptographicKeyRepository;
    private CryptographicKeyItemRepository cryptographicKeyItemRepository;
    private SecretRepository secretRepository;
    private RaProfileRepository raProfileRepository;
    private TokenProfileRepository tokenProfileRepository;
    private VaultProfileRepository vaultProfileRepository;

    // The certificate evaluator answers fields the generic evaluation cannot, such as Has private key.
    private CertificateTriggerEvaluator certificateTriggerEvaluator;
    private TriggerEvaluator<CertificateRequestEntity> certificateRequestTriggerEvaluator;
    private TriggerEvaluator<CryptographicKeyItem> cryptographicKeyItemTriggerEvaluator;
    private TriggerEvaluator<Secret> secretTriggerEvaluator;

    private ComplianceProfileRuleHandler ruleHandler;

    private EventProducer eventProducer;

    private ComplianceSubjectWriter complianceSubjectWriter;

    private EntityManager entityManager;

    private CertificateTypeHandlerRegistry typeHandlerRegistry;

    @Autowired
    public void setTypeHandlerRegistry(CertificateTypeHandlerRegistry typeHandlerRegistry) {
        this.typeHandlerRegistry = typeHandlerRegistry;
    }

    @Autowired
    public void setEntityManager(EntityManager entityManager) {
        this.entityManager = entityManager;
    }

    @Autowired
    public void setEventProducer(EventProducer eventProducer) {
        this.eventProducer = eventProducer;
    }

    @Autowired
    public void setComplianceSubjectWriter(ComplianceSubjectWriter complianceSubjectWriter) {
        this.complianceSubjectWriter = complianceSubjectWriter;
    }

    @Autowired
    public void setSecretRepository(SecretRepository secretRepository) {
        this.secretRepository = secretRepository;
    }

    @Autowired
    public void setConnectorApiFactory(ConnectorApiFactory connectorApiFactory) {
        this.connectorApiFactory = connectorApiFactory;
    }

    @Autowired
    public void setComplianceProfileRepository(ComplianceProfileRepository complianceProfileRepository) {
        this.complianceProfileRepository = complianceProfileRepository;
    }

    @Autowired
    public void setComplianceProfileAssociationRepository(
            ComplianceProfileAssociationRepository complianceProfileAssociationRepository) {
        this.complianceProfileAssociationRepository = complianceProfileAssociationRepository;
    }

    @Autowired
    public void setInternalRuleRepository(ComplianceInternalRuleRepository internalRuleRepository) {
        this.internalRuleRepository = internalRuleRepository;
    }

    @Autowired
    public void setCertificateRepository(CertificateRepository certificateRepository) {
        this.certificateRepository = certificateRepository;
    }

    @Autowired
    public void setCertificateRequestRepository(CertificateRequestRepository certificateRequestRepository) {
        this.certificateRequestRepository = certificateRequestRepository;
    }

    @Autowired
    public void setCryptographicKeyRepository(CryptographicKeyRepository cryptographicKeyRepository) {
        this.cryptographicKeyRepository = cryptographicKeyRepository;
    }

    @Autowired
    public void setCryptographicKeyItemRepository(CryptographicKeyItemRepository cryptographicKeyItemRepository) {
        this.cryptographicKeyItemRepository = cryptographicKeyItemRepository;
    }

    @Autowired
    public void setRaProfileRepository(RaProfileRepository raProfileRepository) {
        this.raProfileRepository = raProfileRepository;
    }

    @Autowired
    public void setTokenProfileRepository(TokenProfileRepository tokenProfileRepository) {
        this.tokenProfileRepository = tokenProfileRepository;
    }

    @Autowired
    public void setVaultProfileRepository(VaultProfileRepository vaultProfileRepository) {
        this.vaultProfileRepository = vaultProfileRepository;
    }

    @Lazy
    @Autowired
    public void setCertificateTriggerEvaluator(CertificateTriggerEvaluator certificateTriggerEvaluator) {
        this.certificateTriggerEvaluator = certificateTriggerEvaluator;
    }

    @Autowired
    public void setCertificateRequestTriggerEvaluator(
            TriggerEvaluator<CertificateRequestEntity> certificateRequestTriggerEvaluator) {
        this.certificateRequestTriggerEvaluator = certificateRequestTriggerEvaluator;
    }

    @Autowired
    public void setCryptographicKeyItemTriggerEvaluator(
            TriggerEvaluator<CryptographicKeyItem> cryptographicKeyItemTriggerEvaluator) {
        this.cryptographicKeyItemTriggerEvaluator = cryptographicKeyItemTriggerEvaluator;
    }

    @Autowired
    public void setSecretTriggerEvaluator(TriggerEvaluator<Secret> secretTriggerEvaluator) {
        this.secretTriggerEvaluator = secretTriggerEvaluator;
    }

    @Autowired
    public void setRuleHandler(ComplianceProfileRuleHandler ruleHandler) {
        this.ruleHandler = ruleHandler;
    }

    /**
     * Authorized external read. The {@code authorizableResource} and {@code authorizableObjectUuid} parameters are
     * intentionally unused in the body: their sole purpose is to be resolved by the
     * {@link ExternalAuthorizationDynamic} interceptor as the OPA authorization subject.
     */
    @Override
    @ExternalAuthorizationDynamic(action = ResourceAction.DETAIL)
    public ComplianceCheckResultDto getComplianceCheckResult(SecuredResource authorizableResource,
            SecuredUUID authorizableObjectUuid, Resource resource, UUID objectUuid) throws NotFoundException {
        return doGetComplianceCheckResult(resource, objectUuid);
    }

    @Override
    @AnyPrincipalEndpoint
    public SecuredUUID resolveComplianceAuthorizableObject(Resource resource, UUID objectUuid) {
        if (objectUuid == null) {
            return null;
        }
        return switch (resource) {
            case CERTIFICATE, SECRET -> SecuredUUID.fromUUID(objectUuid);
            case CRYPTOGRAPHIC_KEY_ITEM -> cryptographicKeyItemRepository
                    .findByUuid(objectUuid)
                    .map(item -> SecuredUUID.fromUUID(item.getKeyUuid()))
                    .orElse(null);
            case CERTIFICATE_REQUEST -> certificateRepository
                    .findUuidsByCertificateRequestUuid(objectUuid)
                    .stream()
                    .findFirst()
                    .map(SecuredUUID::fromUUID)
                    .orElse(null);
            default -> null;
        };
    }

    @Override
    public ComplianceCheckResultDto getComplianceCheckResult(Resource resource, UUID objectUuid)
            throws NotFoundException {
        return doGetComplianceCheckResult(resource, objectUuid);
    }

    private ComplianceCheckResultDto doGetComplianceCheckResult(Resource resource, UUID objectUuid)
            throws NotFoundException {
        logger.debug("Get Compliance Check Result called for resource={} uuid={}", resource.getLabel(), objectUuid);
        if (!resource.complianceSubject() && resource != Resource.CRYPTOGRAPHIC_KEY_ITEM) {
            throw new ValidationException(
                    "Cannot get compliance result for resource %s. Resource does not support compliance check"
                            .formatted(resource.getLabel()));
        }

        ComplianceSubject complianceSubject = switch (resource) {
            case CERTIFICATE -> certificateRepository
                    .findByUuid(objectUuid)
                    .orElseThrow(() -> new NotFoundException(Certificate.class, objectUuid));
            case CERTIFICATE_REQUEST -> certificateRequestRepository
                    .findByUuid(objectUuid)
                    .orElseThrow(() -> new NotFoundException(CertificateRequestEntity.class, objectUuid));
            case CRYPTOGRAPHIC_KEY_ITEM -> cryptographicKeyItemRepository
                    .findByUuid(objectUuid)
                    .orElseThrow(() -> new NotFoundException(CryptographicKeyItem.class, objectUuid));
            case SECRET -> secretRepository
                    .findByUuid(objectUuid)
                    .orElseThrow(() -> new NotFoundException(Secret.class, objectUuid));
            default -> throw new ValidationException(
                    "Cannot get compliance result for resource %s. Resource does not support compliance check"
                            .formatted(resource.getLabel()));
        };

        return getComplianceCheckResult(resource, objectUuid, ComplianceProfileFailures.readResult(complianceSubject));
    }

    @Override
    public ComplianceCheckResultDto getComplianceCheckResult(Resource resource, UUID objectUuid,
            ComplianceResultDto complianceResult) {
        ComplianceCheckResultDto resultDto = new ComplianceCheckResultDto();
        if (complianceResult == null) {
            resultDto.setStatus(ComplianceStatus.NOT_CHECKED);
            return resultDto;
        }
        if (complianceResult.getProviderRules() == null) {
            complianceResult.setProviderRules(new ArrayList<>());
        }

        resultDto.setStatus(complianceResult.getStatus());
        resultDto.setMessage(complianceResult.getMessage());
        resultDto.setTimestamp(complianceResult.getTimestamp());
        // load internal rules
        if (complianceResult.getInternalRules() != null) {
            List<UUID> failedInternalRulesUuids = new ArrayList<>(
                    complianceResult.getInternalRules().getNotCompliant());
            failedInternalRulesUuids.addAll(complianceResult.getInternalRules().getNotApplicable());
            failedInternalRulesUuids.addAll(complianceResult.getInternalRules().getNotAvailable());
            internalRuleRepository.findByUuidIn(failedInternalRulesUuids).forEach(internalRule -> {
                ComplianceRuleStatus status = getFailedRuleStatus(complianceResult.getInternalRules(),
                        internalRule.getUuid());
                resultDto.getFailedRules().add(internalRule.mapToComplianceCheckRuleDto(status));
            });
        }

        // load provider rules
        for (ComplianceResultProviderRulesDto providerRules : complianceResult.getProviderRules()) {
            Set<UUID> failedProviderRulesUuids = new HashSet<>(providerRules.getNotCompliant());
            failedProviderRulesUuids.addAll(providerRules.getNotApplicable());
            failedProviderRulesUuids.addAll(providerRules.getNotAvailable());
            if (failedProviderRulesUuids.isEmpty()) {
                continue;
            }
            ComplianceRulesGroupsBatchDto batchDto = null;
            try {
                batchDto = ruleHandler
                        .getComplianceProviderRulesBatch(providerRules.getConnectorUuid(), providerRules.getKind(),
                                failedProviderRulesUuids, null, false);
            } catch (Exception e) {
                logger
                        .warn("Cannot retrieve compliance rules from provider {} of kind {} when getting compliance result rules of {} with UUID {}. Marking all {} rules as Not Available",
                                providerRules.getConnectorUuid(), providerRules.getKind(), resource, objectUuid,
                                failedProviderRulesUuids.size());
                batchDto = new ComplianceRulesGroupsBatchDto();
                batchDto.setConnectorUuid(providerRules.getConnectorUuid());
                batchDto.setKind(providerRules.getKind());
            }

            for (UUID failedRuleUuid : failedProviderRulesUuids) {
                ComplianceRuleStatus status = getFailedRuleStatus(providerRules, failedRuleUuid);
                var failures = providerRules.getProfileRuleFailures().getOrDefault(failedRuleUuid, List.of());
                resultDto
                        .getFailedRules()
                        .addAll(ruleHandler
                                .mapComplianceCheckProviderRules(batchDto, failedRuleUuid, status, failures));
            }
        }

        return resultDto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.CHECK_COMPLIANCE)
    public void checkComplianceValidation(List<SecuredUUID> uuids, Resource resource, String type)
            throws ValidationException, NotFoundException {
        if (resource != null) {
            if (!resource.complianceSubject()) {
                throw new ValidationException(
                        COMPLIANCE_CHECK_VALIDATION_INVALID_RESOURCE_MESSAGE.formatted(resource.getLabel()));
            }
            ComplianceProfileRuleHandler.getComplianceRuleTypeFromCode(resource, type);
        } else if (type != null) {
            throw new ValidationException(
                    "Cannot check compliance for type %s. Resource must be specified when type is specified"
                            .formatted(type));
        }

        for (SecuredUUID uuid : uuids) {
            if (!complianceProfileRepository.existsById(uuid.getValue())) {
                throw new NotFoundException("Cannot check compliance. Compliance profile with UUID %s not found"
                        .formatted(uuid.getValue()));
            }
        }
    }

    @Override
    @Async
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.CHECK_COMPLIANCE)
    public void checkComplianceAsync(List<SecuredUUID> uuids, Resource resource, String type) {
        logger.debug("CheckComplianceAsync for {} profiles resource={} type={}", uuids.size(), resource, type);
        checkCompliance(uuids, resource, type);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.CHECK_COMPLIANCE)
    public void checkCompliance(List<SecuredUUID> uuids, Resource resource, String type) {
        logger.info("Starting compliance check for {} profiles resource={} type={}", uuids.size(), resource, type);
        IPlatformEnum typeEnum = null;
        if (resource != null) {
            if (!resource.complianceSubject()) {
                throw new ValidationException(
                        COMPLIANCE_CHECK_VALIDATION_INVALID_RESOURCE_MESSAGE.formatted(resource.getLabel()));
            }
            typeEnum = ComplianceProfileRuleHandler.getComplianceRuleTypeFromCode(resource, type);
        } else if (type != null) {
            throw new ValidationException(
                    "Cannot check compliance for type %s. Resource must be specified when type is specified"
                            .formatted(type));
        }

        // load compliance profiles
        ComplianceCheckContext context = new ComplianceCheckContext(resource, typeEnum, ruleHandler,
                getSubjectHandlers(true), connectorApiFactory, eventProducer);
        List<ComplianceProfile> complianceProfiles = complianceProfileRepository
                .findWithAssociationsByUuidIn(uuids.stream().map(SecuredUUID::getValue).toList())
                .stream()
                .filter(p -> !p.getAssociations().isEmpty())
                .toList();
        logger.debug("Loaded {} compliance profiles to be checked", complianceProfiles.size());
        for (ComplianceProfile profile : complianceProfiles) {
            // load compliance subjects
            Map<Resource, Set<ComplianceSubject>> complianceSubjects = new EnumMap<>(Resource.class);
            for (ComplianceProfileAssociation association : profile.getAssociations()) {
                if (!isAssociationResourceCompatible(association.getResource(), resource)) {
                    logger
                            .debug("Skipping association resource {} for requested resource {}",
                                    association.getResource(), resource);
                    continue;
                }

                List<ComplianceSubject> subjects = getComplianceSubjects(association.getResource(),
                        association.getObjectUuid());
                if (!subjects.isEmpty()) {
                    complianceSubjects
                            .computeIfAbsent(getSubjectResouceByAssociationResource(association.getResource()),
                                    r -> new HashSet<>())
                            .addAll(subjects);
                }
            }

            // if no subjects found for any association, skip the profile
            if (complianceSubjects.isEmpty()) {
                logger.debug("No subjects found for compliance profile {}, skipping", profile.getUuid());
                continue;
            }
            logger
                    .debug("Adding compliance profile {} with {} subject resource entries", profile.getUuid(),
                            complianceSubjects.size());
            context.addComplianceProfile(profile, complianceSubjects);
        }
        context.evaluateProfiles();
        var legacy = new LegacyComplianceFailures(complianceProfileAssociationRepository, ruleHandler);
        context.getSubjectHandlers().forEach(legacy::reconcile);
        context.finalizeSubjects();
        logger.info("Completed compliance check for provided profiles");
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.CHECK_COMPLIANCE)
    public void checkResourceObjectsComplianceValidation(Resource resource, List<UUID> objectUuids)
            throws ValidationException, NotFoundException {
        doCheckResourceObjectsComplianceValidation(resource, objectUuids);
        if (resource == Resource.CERTIFICATE) {
            requireACertificateWithComplianceCheck(objectUuids);
        }
    }

    // A check that would skip every selected certificate is refused, as a selection with nothing to check is.
    private void requireACertificateWithComplianceCheck(List<UUID> certificateUuids) {
        List<Certificate> certificates = certificateRepository.findAllById(certificateUuids);
        boolean noneSupported = certificates
                .stream()
                .noneMatch(certificate -> typeHandlerRegistry
                        .supports(certificate, CertificateOperation.CHECK_COMPLIANCE));
        if (!certificates.isEmpty() && noneSupported) {
            typeHandlerRegistry.requireSupport(certificates.getFirst(), CertificateOperation.CHECK_COMPLIANCE);
        }
    }

    @Override
    public void checkResourceObjectsComplianceValidationAsSystem(Resource resource, List<UUID> objectUuids)
            throws ValidationException, NotFoundException {
        doCheckResourceObjectsComplianceValidation(resource, objectUuids);
    }

    private void doCheckResourceObjectsComplianceValidation(Resource resource, List<UUID> objectUuids)
            throws ValidationException, NotFoundException {
        if (resource == Resource.CERTIFICATE_REQUEST || (!resource.complianceSubject()
                && !resource.hasComplianceProfiles() && resource != Resource.CRYPTOGRAPHIC_KEY_ITEM)) {
            throw new ValidationException(
                    "Cannot check compliance for resource %s. Resource does not support compliance check or does not allow association of compliance profiles"
                            .formatted(resource.getLabel()));
        }

        for (UUID objectUuid : objectUuids) {
            boolean exists = switch (resource) {
                case CERTIFICATE -> certificateRepository.existsById(objectUuid);
                case CRYPTOGRAPHIC_KEY -> cryptographicKeyRepository.existsById(objectUuid);
                case CRYPTOGRAPHIC_KEY_ITEM -> cryptographicKeyItemRepository.existsById(objectUuid);
                case SECRET -> secretRepository.existsById(objectUuid);
                case RA_PROFILE -> raProfileRepository.existsById(objectUuid);
                case TOKEN_PROFILE -> tokenProfileRepository.existsById(objectUuid);
                case VAULT_PROFILE -> vaultProfileRepository.existsById(objectUuid);
                default -> throw new ValidationException(
                        COMPLIANCE_CHECK_VALIDATION_INVALID_RESOURCE_MESSAGE.formatted(resource.getLabel()));
            };
            if (!exists) {
                throw new NotFoundException("Cannot check compliance. %s with UUID %s not found"
                        .formatted(resource.getLabel(), objectUuid));
            }
        }

        // The check skips profiles without a compliance profile, so a selection is refused only when none has one.
        if (resource.hasComplianceProfiles() && !objectUuids.isEmpty()
                && !complianceProfileAssociationRepository.existsByResourceAndObjectUuidIn(resource, objectUuids)) {
            String profileNames = String.join(", ", findProfileNames(resource, objectUuids));
            throw new ValidationException(
                    "Cannot check compliance. No compliance profile is associated with requested %s(s): %s"
                            .formatted(resource.getLabel(), profileNames));
        }
    }

    private List<String> findProfileNames(Resource resource, List<UUID> profileUuids) {
        Stream<String> profileNames = switch (resource) {
            case RA_PROFILE -> raProfileRepository.findAllById(profileUuids).stream().map(RaProfile::getName);
            case TOKEN_PROFILE -> tokenProfileRepository.findAllById(profileUuids).stream().map(TokenProfile::getName);
            case VAULT_PROFILE -> vaultProfileRepository.findAllById(profileUuids).stream().map(VaultProfile::getName);
            default -> Stream.empty();
        };
        return profileNames.sorted().toList();
    }

    @Override
    @Async
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.CHECK_COMPLIANCE)
    public void checkResourceObjectComplianceAsync(Resource resource, UUID objectUuid) {
        checkResourceObjectsComplianceAsync(resource, List.of(objectUuid));
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.CHECK_COMPLIANCE)
    public void checkResourceObjectCompliance(Resource resource, UUID objectUuid) {
        checkResourceObjectsComplianceAsync(resource, List.of(objectUuid));
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void checkResourceObjectComplianceAsSystem(Resource resource, UUID objectUuid) {
        checkResourceObjectsComplianceAsync(resource, List.of(objectUuid));
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void checkCertificateRequestComplianceAsSystem(UUID certificateUuid, UUID requestUuid) {
        IssuanceRequest issuance = certificateRepository
                .findForRequestCompliance(certificateUuid, requestUuid)
                .orElseThrow(
                        () -> new ValidationException("The certificate request is no longer available for issuance."));
        if (supportsComplianceCheck(issuance.getCertificate())) {
            checkResourceObjectsCompliance(Resource.CERTIFICATE, List.of(certificateUuid), issuance);
        }
    }

    @Override
    @Async
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.CHECK_COMPLIANCE)
    public void checkResourceObjectsComplianceAsync(Resource resource, List<UUID> objectUuids) {
        checkResourceObjectsCompliance(resource, objectUuids, null);
    }

    private void checkResourceObjectsCompliance(Resource resource, List<UUID> objectUuids,
            @Nullable IssuanceRequest issuance) {
        logger.info("Starting compliance check for resource={} objectCount={}", resource, objectUuids.size());
        if (resource == Resource.CERTIFICATE_REQUEST || (!resource.complianceSubject()
                && !resource.hasComplianceProfiles() && resource != Resource.CRYPTOGRAPHIC_KEY_ITEM)) {
            throw new ValidationException(
                    "Cannot check compliance for resource %s. Resource does not support compliance check or does not allow association of compliance profiles"
                            .formatted(resource.getLabel()));
        }

        Map<UUID, ComplianceProfile> complianceProfilesMap = new HashMap<>();
        Map<UUID, Map<Resource, Set<ComplianceSubject>>> complianceProfileSubjectsMap = new HashMap<>();
        Map<Resource, Set<ComplianceSubject>> subjectsWithoutProfile = new EnumMap<>(Resource.class);
        if (issuance == null) {
            loadComplianceProfilesFromComplianceSubjects(resource, objectUuids, complianceProfilesMap,
                    complianceProfileSubjectsMap, subjectsWithoutProfile);
        } else if (!loadComplianceProfilesWithSubjects(complianceProfilesMap, complianceProfileSubjectsMap,
                Resource.RA_PROFILE, issuance.getRaProfileUuid(), Resource.CERTIFICATE_REQUEST,
                List.of(issuance.getRequest()))) {
            addSubjectWithoutProfile(subjectsWithoutProfile, Resource.CERTIFICATE_REQUEST, issuance.getRequest());
            keepSubjectsWithoutDirectProfile(subjectsWithoutProfile);
        }

        Map<Resource, ComplianceSubjectHandler<? extends ComplianceSubject>> subjectHandlers = getSubjectHandlers(
                false);
        ComplianceCheckContext context = new ComplianceCheckContext(null, null, ruleHandler, subjectHandlers,
                connectorApiFactory, eventProducer);
        for (ComplianceProfile profile : complianceProfilesMap.values()) {
            context.addComplianceProfile(profile, complianceProfileSubjectsMap.get(profile.getUuid()));
        }
        context.evaluateProfiles();
        context.finalizeSubjects();
        subjectsWithoutProfile
                .forEach((subjectResource, subjects) -> subjects
                        .forEach(subjectHandlers.get(subjectResource)::clearComplianceResult));
        logger.info("Completed compliance check for resource {} on {} objects", resource, objectUuids.size());
    }

    /**
     * Collects the compliance profiles that apply to the objects through their RA, token or vault profile. A
     * certificate, request, key item or secret none applies to is collected into {@code subjectsWithoutProfile}, unless
     * a profile is associated with the subject itself; checking an RA, token or vault profile collects none.
     */
    private void loadComplianceProfilesFromComplianceSubjects(Resource resource, List<UUID> objectUuids,
            Map<UUID, ComplianceProfile> complianceProfilesMap,
            Map<UUID, Map<Resource, Set<ComplianceSubject>>> complianceProfileSubjectsMap,
            Map<Resource, Set<ComplianceSubject>> subjectsWithoutProfile) {
        switch (resource) {
            case CERTIFICATE -> {
                List<Certificate> certificates = certificateRepository.findByUuidInAndArchivedFalse(objectUuids);
                for (Certificate certificate : certificates) {
                    boolean issued = certificate.getCertificateContentId() != null;
                    ComplianceSubject subject = issued ? certificate : certificate.getCertificateRequestEntity();
                    if (subject == null || !supportsComplianceCheck(certificate)) {
                        continue;
                    }
                    Resource subjectResource = issued ? Resource.CERTIFICATE : Resource.CERTIFICATE_REQUEST;
                    if (!loadComplianceProfilesWithSubjects(complianceProfilesMap, complianceProfileSubjectsMap,
                            Resource.RA_PROFILE, certificate.getRaProfileUuid(), subjectResource, List.of(subject))) {
                        addSubjectWithoutProfile(subjectsWithoutProfile, subjectResource, subject);
                    }
                }
            }
            case CRYPTOGRAPHIC_KEY -> {
                List<CryptographicKey> keys = cryptographicKeyRepository.findByUuidIn(objectUuids);
                for (CryptographicKey key : keys) {
                    if (!loadComplianceProfilesWithSubjects(complianceProfilesMap, complianceProfileSubjectsMap,
                            Resource.TOKEN_PROFILE, key.getTokenProfileUuid(), Resource.CRYPTOGRAPHIC_KEY,
                            new ArrayList<>(key.getItems()))) {
                        key
                                .getItems()
                                .forEach(keyItem -> addSubjectWithoutProfile(subjectsWithoutProfile,
                                        Resource.CRYPTOGRAPHIC_KEY, keyItem));
                    }
                }
            }
            case CRYPTOGRAPHIC_KEY_ITEM -> {
                List<CryptographicKeyItem> keyItems = cryptographicKeyItemRepository.findByUuidIn(objectUuids);
                for (CryptographicKeyItem keyItem : keyItems) {
                    UUID tokenProfileUuid = keyItem.getKey() == null ? null : keyItem.getKey().getTokenProfileUuid();
                    if (!loadComplianceProfilesWithSubjects(complianceProfilesMap, complianceProfileSubjectsMap,
                            Resource.TOKEN_PROFILE, tokenProfileUuid, Resource.CRYPTOGRAPHIC_KEY, List.of(keyItem))) {
                        addSubjectWithoutProfile(subjectsWithoutProfile, Resource.CRYPTOGRAPHIC_KEY, keyItem);
                    }
                }
            }
            case SECRET -> {
                List<Secret> secrets = secretRepository.findByUuidIn(objectUuids);
                for (Secret secret : secrets) {
                    if (!loadComplianceProfilesWithSubjects(complianceProfilesMap, complianceProfileSubjectsMap,
                            Resource.VAULT_PROFILE, secret.getSourceVaultProfileUuid(), Resource.SECRET,
                            List.of(secret))) {
                        addSubjectWithoutProfile(subjectsWithoutProfile, Resource.SECRET, secret);
                    }
                }
            }
            case RA_PROFILE -> {
                for (UUID associationObjectUuid : objectUuids) {
                    if (complianceProfileAssociationRepository
                            .countByResourceAndObjectUuid(Resource.RA_PROFILE, associationObjectUuid) == 0) {
                        continue;
                    }
                    List<Certificate> certificates = certificateRepository
                            .findByRaProfileUuidAndCertificateContentIdNotNullAndArchivedFalse(associationObjectUuid)
                            .stream()
                            .filter(this::supportsComplianceCheck)
                            .toList();
                    loadComplianceProfilesWithSubjects(complianceProfilesMap, complianceProfileSubjectsMap,
                            Resource.RA_PROFILE, associationObjectUuid, Resource.CERTIFICATE,
                            new ArrayList<>(certificates));
                }
            }
            case TOKEN_PROFILE -> {
                for (UUID associationObjectUuid : objectUuids) {
                    if (complianceProfileAssociationRepository
                            .countByResourceAndObjectUuid(Resource.TOKEN_PROFILE, associationObjectUuid) == 0) {
                        continue;
                    }
                    List<CryptographicKeyItem> keyItems = cryptographicKeyItemRepository
                            .findByKeyTokenProfileUuid(associationObjectUuid);
                    loadComplianceProfilesWithSubjects(complianceProfilesMap, complianceProfileSubjectsMap,
                            Resource.TOKEN_PROFILE, associationObjectUuid, Resource.CRYPTOGRAPHIC_KEY,
                            new ArrayList<>(keyItems));
                }
            }
            case VAULT_PROFILE -> {
                for (UUID associationObjectUuid : objectUuids) {
                    if (complianceProfileAssociationRepository
                            .countByResourceAndObjectUuid(Resource.VAULT_PROFILE, associationObjectUuid) == 0) {
                        continue;
                    }
                    List<Secret> secrets = secretRepository.findBySourceVaultProfileUuid(associationObjectUuid);
                    loadComplianceProfilesWithSubjects(complianceProfilesMap, complianceProfileSubjectsMap,
                            Resource.VAULT_PROFILE, associationObjectUuid, Resource.SECRET, new ArrayList<>(secrets));
                }
            }
            default -> throw new ValidationException(
                    COMPLIANCE_CHECK_VALIDATION_INVALID_RESOURCE_MESSAGE.formatted(resource.getLabel()));
        }
        keepSubjectsWithoutDirectProfile(subjectsWithoutProfile);
    }

    private ComplianceRuleStatus getFailedRuleStatus(ComplianceResultRulesDto complianceResultRules, UUID ruleUuid) {
        if (complianceResultRules.getNotCompliant().contains(ruleUuid)) {
            return ComplianceRuleStatus.NOK;
        }
        return complianceResultRules.getNotAvailable().contains(ruleUuid)
                ? ComplianceRuleStatus.NOT_AVAILABLE
                : ComplianceRuleStatus.NA;
    }

    /**
     * @return whether any compliance profile is associated with the object
     */
    private boolean loadComplianceProfilesWithSubjects(Map<UUID, ComplianceProfile> complianceProfilesMap,
            Map<UUID, Map<Resource, Set<ComplianceSubject>>> complianceProfileSubjectsMap, Resource resource,
            UUID associationObjectUuid, Resource subjectResource, Collection<ComplianceSubject> complianceSubjects) {
        if (associationObjectUuid == null) {
            return false;
        }
        List<ComplianceProfile> complianceProfiles = complianceProfileAssociationRepository
                .findDistinctByResourceAndObjectUuid(resource, associationObjectUuid)
                .stream()
                .map(ComplianceProfileAssociation::getComplianceProfile)
                .toList();
        for (ComplianceProfile profile : complianceProfiles) {
            complianceProfilesMap.putIfAbsent(profile.getUuid(), profile);
            complianceProfileSubjectsMap
                    .computeIfAbsent(profile.getUuid(), k -> new EnumMap<>(Resource.class))
                    .computeIfAbsent(subjectResource, r -> new HashSet<>())
                    .addAll(complianceSubjects);
        }
        return !complianceProfiles.isEmpty();
    }

    private static void addSubjectWithoutProfile(Map<Resource, Set<ComplianceSubject>> subjectsWithoutProfile,
            Resource subjectResource, ComplianceSubject subject) {
        subjectsWithoutProfile.computeIfAbsent(subjectResource, r -> new HashSet<>()).add(subject);
    }

    /**
     * A profile associated with the subject itself is applied only by a check of that profile, which this check does
     * not run, so the result it stored is kept. A key item counts as associated through its key too.
     */
    private void keepSubjectsWithoutDirectProfile(Map<Resource, Set<ComplianceSubject>> subjectsWithoutProfile) {
        subjectsWithoutProfile.forEach((subjectResource, subjects) -> {
            if (subjectResource == Resource.CRYPTOGRAPHIC_KEY) {
                Set<UUID> associatedItems = findAssociated(Resource.CRYPTOGRAPHIC_KEY_ITEM,
                        subjects.stream().map(ComplianceSubject::getUuid).toList());
                Set<UUID> associatedKeys = findAssociated(Resource.CRYPTOGRAPHIC_KEY,
                        subjects.stream().map(subject -> ((CryptographicKeyItem) subject).getKeyUuid()).toList());
                subjects
                        .removeIf(subject -> associatedItems.contains(subject.getUuid())
                                || associatedKeys.contains(((CryptographicKeyItem) subject).getKeyUuid()));
            } else {
                Set<UUID> associated = findAssociated(subjectResource,
                        subjects.stream().map(ComplianceSubject::getUuid).toList());
                subjects.removeIf(subject -> associated.contains(subject.getUuid()));
            }
        });
    }

    private Set<UUID> findAssociated(Resource resource, Collection<UUID> objectUuids) {
        return complianceProfileAssociationRepository.findAssociatedObjectUuids(resource, objectUuids);
    }

    private boolean isAssociationResourceCompatible(Resource associationResource, Resource resource) {
        if (resource == null) {
            return true;
        }

        return switch (resource) {
            case CERTIFICATE, CERTIFICATE_REQUEST ->
                associationResource == Resource.CERTIFICATE || associationResource == Resource.CERTIFICATE_REQUEST
                        || associationResource == Resource.RA_PROFILE;
            case CRYPTOGRAPHIC_KEY,
                    CRYPTOGRAPHIC_KEY_ITEM ->
                associationResource == Resource.CRYPTOGRAPHIC_KEY
                        || associationResource == Resource.CRYPTOGRAPHIC_KEY_ITEM
                        || associationResource == Resource.TOKEN_PROFILE;
            case SECRET -> associationResource == Resource.VAULT_PROFILE || associationResource == Resource.SECRET;
            default -> false;
        };
    }

    private Resource getSubjectResouceByAssociationResource(Resource associationResource) {
        return switch (associationResource) {
            case CERTIFICATE, RA_PROFILE -> Resource.CERTIFICATE;
            case CERTIFICATE_REQUEST -> Resource.CERTIFICATE_REQUEST;
            case CRYPTOGRAPHIC_KEY, CRYPTOGRAPHIC_KEY_ITEM, TOKEN_PROFILE -> Resource.CRYPTOGRAPHIC_KEY;
            case SECRET, VAULT_PROFILE -> Resource.SECRET;
            default ->
                throw new ValidationException("Cannot determine compliance subject resource for association resource %s"
                        .formatted(associationResource.getLabel()));
        };
    }

    // a certificate whose type has no compliance check is left out of a check instead of failing it
    private boolean supportsComplianceCheck(Certificate certificate) {
        boolean supported = typeHandlerRegistry.supports(certificate, CertificateOperation.CHECK_COMPLIANCE);
        if (!supported) {
            logger
                    .debug("Skipping compliance check of certificate {}: its type does not support it",
                            certificate.getUuid());
        }
        return supported;
    }

    private <T extends ComplianceSubject> List<T> getComplianceSubjects(Resource associationResource,
            UUID associationObjectUuid) {
        // Filter by access control or if user can check compliance, allow listing of objects as subjects for compliance
        // check?
        return (List<T>) switch (associationResource) {
            case CERTIFICATE -> certificateRepository
                    .findByUuidInAndCertificateContentIdNotNullAndArchivedFalse(List.of(associationObjectUuid))
                    .stream()
                    .filter(this::supportsComplianceCheck)
                    .toList();
            case CERTIFICATE_REQUEST -> certificateRequestRepository
                    .findByUuidIn(List.of(associationObjectUuid))
                    .map(List::of)
                    .orElse(List.of());
            case CRYPTOGRAPHIC_KEY -> cryptographicKeyItemRepository.findByKeyUuidIn(List.of(associationObjectUuid));
            case CRYPTOGRAPHIC_KEY_ITEM ->
                cryptographicKeyItemRepository.findByUuid(associationObjectUuid).map(List::of).orElse(List.of());
            case SECRET -> secretRepository.findByUuidIn(List.of(associationObjectUuid));
            case RA_PROFILE -> certificateRepository
                    .findByRaProfileUuidAndCertificateContentIdNotNullAndArchivedFalse(associationObjectUuid)
                    .stream()
                    .filter(this::supportsComplianceCheck)
                    .toList();
            case TOKEN_PROFILE -> cryptographicKeyItemRepository.findByKeyTokenProfileUuid(associationObjectUuid);
            case VAULT_PROFILE -> secretRepository.findBySourceVaultProfileUuid(associationObjectUuid);
            default -> List.of();
        };
    }

    private Map<Resource, ComplianceSubjectHandler<? extends ComplianceSubject>> getSubjectHandlers(
            boolean checkByProfiles) {
        Map<Resource, ComplianceSubjectHandler<? extends ComplianceSubject>> map = new EnumMap<>(Resource.class);
        map
                .put(Resource.CERTIFICATE, new ComplianceSubjectHandler<>(checkByProfiles, Resource.CERTIFICATE,
                        certificateTriggerEvaluator, certificateRepository, complianceSubjectWriter, entityManager));
        map
                .put(Resource.CERTIFICATE_REQUEST,
                        new ComplianceSubjectHandler<>(checkByProfiles, Resource.CERTIFICATE_REQUEST,
                                certificateRequestTriggerEvaluator, certificateRequestRepository,
                                complianceSubjectWriter, entityManager));
        map
                .put(Resource.CRYPTOGRAPHIC_KEY,
                        new ComplianceSubjectHandler<>(checkByProfiles, Resource.CRYPTOGRAPHIC_KEY_ITEM,
                                cryptographicKeyItemTriggerEvaluator, cryptographicKeyItemRepository,
                                complianceSubjectWriter, entityManager));
        map
                .put(Resource.SECRET, new ComplianceSubjectHandler<>(checkByProfiles, Resource.SECRET,
                        secretTriggerEvaluator, secretRepository, complianceSubjectWriter, entityManager));

        return map;
    }
}

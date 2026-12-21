package com.otilm.core.service.impl;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.acme.AcmeProfileEditRequestDto;
import com.otilm.api.model.client.acme.AcmeProfileRequestDto;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.core.acme.AcmeEabKeyDto;
import com.otilm.api.model.core.acme.AcmeIdentifierAuthorizationMode;
import com.otilm.api.model.core.acme.AcmePreauthorizedIdentifierDto;
import com.otilm.api.model.core.acme.AcmeProfileDto;
import com.otilm.api.model.core.acme.AcmeProfileListDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.scheduler.PaginationRequestDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.type.AuthorityCertificateTypes;
import com.otilm.core.dao.entity.ProtocolCertificateAssociations;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.Secret;
import com.otilm.core.dao.entity.UniquelyIdentifiedAndAudited;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.entity.acme.AcmeProfile_;
import com.otilm.core.dao.repository.AcmeProfileRepository;
import com.otilm.core.dao.repository.ProtocolCertificateAssociationsRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.SecretRepository;
import com.otilm.core.dao.repository.acme.AcmeAccountRepository;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.AuthorizationEnforcer;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.security.authz.SecurityResourceFilter;
import com.otilm.core.service.AcmeProfileExternalService;
import com.otilm.core.service.AcmeProfileInternalService;
import com.otilm.core.service.CommentInternalService;
import com.otilm.core.service.RaProfileInternalService;
import com.otilm.core.service.acme.AcmeConstants;
import com.otilm.core.service.acme.eab.AcmeEabKeys;
import com.otilm.core.service.acme.identifier.AcmeIdentifierPolicy;
import com.otilm.core.service.model.SecuredList;
import com.otilm.core.service.v2.ExtendedAttributeService;
import com.otilm.core.util.ValidatorUtil;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import static com.otilm.core.cbom.ingest.CbomAssetIngestService.DATABASE_UUID_ORDER;

@Service(Resource.Codes.ACME_PROFILE)
@Transactional
public class AcmeProfileServiceImpl implements AcmeProfileExternalService, AcmeProfileInternalService {

    private static final Logger logger = LoggerFactory.getLogger(AcmeProfileServiceImpl.class);
    private static final String DELETE_FAILED = "Delete failed";
    private final AcmeProfileRepository acmeProfileRepository;
    @PersistenceContext
    private EntityManager entityManager;
    private AcmeAccountRepository acmeAccountRepository;
    private RaProfileInternalService raProfileService;
    private RaProfileRepository raProfileRepository;
    private AuthorityCertificateTypes authorityCertificateTypes;
    private ExtendedAttributeService extendedAttributeService;
    private AttributeEngine attributeEngine;
    private ProtocolCertificateAssociationsRepository certificateAssociationRepository;

    private CommentInternalService commentService;
    private SecretRepository secretRepository;
    private AuthorizationEnforcer authorizationEnforcer;

    @Autowired
    public void setCommentService(CommentInternalService commentService) {
        this.commentService = commentService;
    }

    @Autowired
    public void setSecretRepository(SecretRepository secretRepository) {
        this.secretRepository = secretRepository;
    }

    @Autowired
    public void setAuthorizationEnforcer(AuthorizationEnforcer authorizationEnforcer) {
        this.authorizationEnforcer = authorizationEnforcer;
    }

    @Autowired
    public void setCertificateAssociationRepository(
            ProtocolCertificateAssociationsRepository certificateAssociationRepository) {
        this.certificateAssociationRepository = certificateAssociationRepository;
    }

    @Autowired
    public AcmeProfileServiceImpl(AcmeProfileRepository acmeProfileRepository) {
        this.acmeProfileRepository = acmeProfileRepository;
    }

    @Autowired
    public void setAcmeAccountRepository(AcmeAccountRepository acmeAccountRepository) {
        this.acmeAccountRepository = acmeAccountRepository;
    }

    @Autowired
    public void setAttributeEngine(AttributeEngine attributeEngine) {
        this.attributeEngine = attributeEngine;
    }

    @Autowired
    public void setRaProfileService(RaProfileInternalService raProfileRepository) {
        this.raProfileService = raProfileRepository;
    }

    @Autowired
    public void setRaProfileRepository(RaProfileRepository raProfileRepository) {
        this.raProfileRepository = raProfileRepository;
    }

    @Autowired
    public void setExtendedAttributeService(ExtendedAttributeService extendedAttributeService) {
        this.extendedAttributeService = extendedAttributeService;
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.LIST)
    public List<AcmeProfileListDto> listAcmeProfile(SecurityFilter filter) {
        logger.debug("Getting all the ACME Profiles available in the database");
        return acmeProfileRepository
                .findUsingSecurityFilter(filter)
                .stream()
                .map(AcmeProfile::mapToDtoSimple)
                .collect(Collectors.toList());
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.DETAIL)
    public AcmeProfileDto getAcmeProfile(SecuredUUID uuid) throws NotFoundException {
        logger.info("Requesting the details for the ACME Profile with uuid {}", uuid);
        AcmeProfile acmeProfile = getAcmeProfileEntity(uuid);

        return mapToDetailDto(acmeProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.CREATE)
    public AcmeProfileDto createAcmeProfile(AcmeProfileRequestDto request) throws AlreadyExistException,
            ValidationException, ConnectorException, AttributeException, NotFoundException {
        if (request.getName() == null || request.getName().isEmpty()) {
            throw new ValidationException(ValidationError.create("Name cannot be empty"));
        }
        if (ValidatorUtil.containsUnreservedCharacters(request.getName())) {
            throw new ValidationException(ValidationError
                    .create("Name can contain only unreserved URI characters (alphanumeric, hyphen, period, underscore, and tilde)"));
        }
        if (request.getValidity() != null && request.getValidity() < 0) {
            throw new ValidationException(ValidationError.create("Order Validity cannot be less than 0"));
        }
        if (request.getRetryInterval() != null && request.getRetryInterval() < 0) {
            throw new ValidationException(ValidationError.create("Retry Interval cannot be less than 0"));
        }

        logger.info("Creating a new ACME Profile");

        if (acmeProfileRepository.existsByName(request.getName())) {
            throw new AlreadyExistException("ACME Profile with same name already exists");
        }

        RaProfile raProfile = null;
        if (request.getRaProfileUuid() != null && !request.getRaProfileUuid().isEmpty()) {
            raProfile = getX509RaProfile(request.getRaProfileUuid());
            if (ValidatorUtil.containsUnreservedCharacters(raProfile.getName())) {
                throw new ValidationException(ValidationError
                        .create("RA Profile name can contain only unreserved URI characters (alphanumeric, hyphen, period, underscore, and tilde)"));
            }
            extendedAttributeService
                    .mergeAndValidateIssueAttributes(raProfile, request.getIssueCertificateAttributes());
            extendedAttributeService
                    .mergeAndValidateRevokeAttributes(raProfile, request.getRevokeCertificateAttributes());
        }

        attributeEngine.validateCustomAttributesContent(Resource.ACME_PROFILE, request.getCustomAttributes());

        AcmeProfile acmeProfile = new AcmeProfile();
        acmeProfile.setEnabled(false);
        acmeProfile.setName(request.getName());
        acmeProfile.setDescription(request.getDescription());
        acmeProfile.setDnsResolverIp(request.getDnsResolverIp());
        acmeProfile.setDnsResolverPort(request.getDnsResolverPort());
        acmeProfile
                .setRetryInterval(
                        Optional.ofNullable(request.getRetryInterval()).orElse(AcmeConstants.DEFAULT_RETRY_INTERVAL));
        acmeProfile
                .setValidity(Optional.ofNullable(request.getValidity()).orElse(AcmeConstants.DEFAULT_ORDER_VALIDITY));
        acmeProfile.setWebsite(request.getWebsiteUrl());
        applyRenewalInfo(acmeProfile, request.getRenewalInfoEnabled(), request.getRenewalInfoRetryAfter());
        acmeProfile.setTermsOfServiceUrl(request.getTermsOfServiceUrl());
        acmeProfile.setRequireContact(request.isRequireContact());
        acmeProfile.setRequireTermsOfService(request.isRequireTermsOfService());
        acmeProfile.setDisableNewOrders(false);
        acmeProfile.setRaProfile(raProfile);
        acmeProfile.setEabSecretUuids(resolveEabSecrets(request.getEabSecretUuids()));
        requireTermsUrlWhenAgreementIsRequired(acmeProfile);
        acmeProfile
                .setPreauthorizedIdentifiers(new ArrayList<>(request.getPreauthorizedIdentifiers() == null
                        ? List.of()
                        : request.getPreauthorizedIdentifiers()));
        if (request.getIdentifierAuthorizationMode() != null) {
            acmeProfile.setIdentifierAuthorizationMode(request.getIdentifierAuthorizationMode());
        }
        requirePolicyWhenPreauthorizedOnly(acmeProfile);
        if (request.getCertificateAssociations() != null && !request.getCertificateAssociations().isEmpty()) {
            ProtocolCertificateAssociations certificateAssociation = new ProtocolCertificateAssociations();
            certificateAssociation.setOwnerUuid(request.getCertificateAssociations().getOwnerUuid());
            certificateAssociation.setGroupUuids(request.getCertificateAssociations().getGroupUuids());
            certificateAssociation.setCustomAttributes(request.getCertificateAssociations().getCustomAttributes());
            certificateAssociationRepository.save(certificateAssociation);
            acmeProfile.setCertificateAssociations(certificateAssociation);
            acmeProfile.setCertificateAssociationsUuid(certificateAssociation.getUuid());
        }
        acmeProfile = acmeProfileRepository.save(acmeProfile);

        SecurityResourceFilter customAttributesFilter = attributeEngine.loadCustomAttributesSecurityResourceFilter();
        return updateAndMapDtoAttributes(acmeProfile, raProfile, request.getIssueCertificateAttributes(),
                request.getRevokeCertificateAttributes(), request.getCustomAttributes(), customAttributesFilter);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.UPDATE)
    public AcmeProfileDto editAcmeProfile(SecuredUUID uuid, AcmeProfileEditRequestDto request)
            throws ConnectorException, AttributeException, NotFoundException {
        AcmeProfile acmeProfile = getAcmeProfileEntity(uuid);
        attributeEngine.validateCustomAttributesContent(Resource.ACME_PROFILE, request.getCustomAttributes());

        RaProfile raProfile = null;
        if (request.getRaProfileUuid() != null) {
            raProfile = getX509RaProfile(request.getRaProfileUuid());
            if (ValidatorUtil.containsUnreservedCharacters(raProfile.getName())) {
                throw new ValidationException(ValidationError
                        .create("RA Profile name can contain only unreserved URI characters (alphanumeric, hyphen, period, underscore, and tilde)"));
            }
            extendedAttributeService
                    .mergeAndValidateIssueAttributes(raProfile, request.getIssueCertificateAttributes());
            extendedAttributeService
                    .mergeAndValidateRevokeAttributes(raProfile, request.getRevokeCertificateAttributes());
        }
        Optional<List<UUID>> eabSecretUuids = resolveRequestedEabSecrets(request.getEabSecretUuids());
        SecurityResourceFilter customAttributesFilter = attributeEngine.loadCustomAttributesSecurityResourceFilter();

        acmeProfile = lockedAsItStands(acmeProfile).orElseThrow(() -> new NotFoundException(AcmeProfile.class, uuid));
        if (request.isRequireContact() != null) {
            acmeProfile.setRequireContact(request.isRequireContact());
        }
        if (request.isRequireTermsOfService() != null) {
            acmeProfile.setRequireTermsOfService(request.isRequireTermsOfService());
        }
        if (request.isTermsOfServiceChangeDisable() != null) {
            acmeProfile.setDisableNewOrders(request.isTermsOfServiceChangeDisable());
        }

        if (raProfile == null
                && acmeAccountRepository.existsByAcmeProfileUuidAndIsDefaultRaProfileTrue(acmeProfile.getUuid())) {
            throw new ValidationException(ValidationError
                    .create("Cannot remove the RA Profile from ACME Profile '" + acmeProfile.getName() + "' because "
                            + "there are existing ACME accounts registered under this profile. "
                            + "Removing the RA Profile would invalidate those accounts."));
        }

        // delete old connector data attributes content
        UUID oldConnectorUuid = acmeProfile.getRaProfile() == null
                ? null
                : acmeProfile.getRaProfile().getAuthorityInstanceReference().getConnectorUuid();
        if (oldConnectorUuid != null) {
            attributeEngine
                    .deleteOperationObjectAttributesContent(AttributeType.DATA,
                            ObjectAttributeContentInfo
                                    .builder(Resource.ACME_PROFILE, acmeProfile.getUuid())
                                    .connector(oldConnectorUuid)
                                    .operation(AttributeOperation.CERTIFICATE_ISSUE)
                                    .build());
            attributeEngine
                    .deleteOperationObjectAttributesContent(AttributeType.DATA,
                            ObjectAttributeContentInfo
                                    .builder(Resource.ACME_PROFILE, acmeProfile.getUuid())
                                    .connector(oldConnectorUuid)
                                    .operation(AttributeOperation.CERTIFICATE_REVOKE)
                                    .build());
        }

        acmeProfile.setRaProfile(raProfile);

        acmeProfile.setDescription(request.getDescription());

        acmeProfile.setDnsResolverIp(request.getDnsResolverIp());
        acmeProfile.setDnsResolverPort(request.getDnsResolverPort());

        if (request.getRetryInterval() != null) {
            if (request.getRetryInterval() < 0) {
                throw new ValidationException(ValidationError.create("Retry Interval cannot be less than 0"));
            }
            acmeProfile.setRetryInterval(request.getRetryInterval());
        } else {
            acmeProfile.setRetryInterval(null);
        }
        if (request.getValidity() != null) {
            if (request.getValidity() < 0) {
                throw new ValidationException(ValidationError.create("Order Validity cannot be less than 0"));
            }
            acmeProfile.setValidity(request.getValidity());
        } else {
            acmeProfile.setValidity(null);
        }
        acmeProfile.setTermsOfServiceUrl(request.getTermsOfServiceUrl());
        acmeProfile.setWebsite(request.getWebsiteUrl());
        if (request.getRenewalInfoEnabled() != null) {
            acmeProfile.setRenewalInfoEnabled(request.getRenewalInfoEnabled());
        }
        if (request.getRenewalInfoRetryAfter() != null) {
            acmeProfile.setRenewalInfoRetryAfter(request.getRenewalInfoRetryAfter());
        }
        acmeProfile.setTermsOfServiceChangeUrl(request.getTermsOfServiceChangeUrl());
        eabSecretUuids.ifPresent(acmeProfile::setEabSecretUuids);
        requireTermsUrlWhenAgreementIsRequired(acmeProfile);
        if (request.getPreauthorizedIdentifiers() != null) {
            acmeProfile.setPreauthorizedIdentifiers(new ArrayList<>(request.getPreauthorizedIdentifiers()));
        }
        if (request.getIdentifierAuthorizationMode() != null) {
            acmeProfile.setIdentifierAuthorizationMode(request.getIdentifierAuthorizationMode());
        }
        requirePolicyWhenPreauthorizedOnly(acmeProfile);

        UUID certificateAssociationUuid = null;
        ProtocolCertificateAssociations certificateAssociation = null;
        if (request.getCertificateAssociations() != null && !request.getCertificateAssociations().isEmpty()) {
            certificateAssociation = getCertificateAssociation(request, acmeProfile);
            certificateAssociationRepository.save(certificateAssociation);
            certificateAssociationUuid = certificateAssociation.getUuid();
        }
        acmeProfile.setCertificateAssociations(certificateAssociation);
        acmeProfile.setCertificateAssociationsUuid(certificateAssociationUuid);

        acmeProfile = acmeProfileRepository.save(acmeProfile);

        if (raProfile != null) {
            // Keep as the last because it will flush and evict all entities from the Hibernate first-level cache.
            acmeAccountRepository.updateRaProfileForDefaultAccounts(acmeProfile.getUuid(), raProfile.getUuid());
        }

        return updateAndMapDtoAttributes(acmeProfile, raProfile, request.getIssueCertificateAttributes(),
                request.getRevokeCertificateAttributes(), request.getCustomAttributes(), customAttributesFilter);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.CREATE)
    public AcmeEabKeyDto generateEabKey() {
        AcmeEabKeyDto dto = new AcmeEabKeyDto();
        dto.setKey(AcmeEabKeys.generate());
        return dto;
    }

    /** The secrets an edit names, or empty when the edit leaves the profile's secrets as they are. */
    private Optional<List<UUID>> resolveRequestedEabSecrets(List<UUID> requested) {
        if (requested == null) {
            return Optional.empty();
        }
        return Optional.of(resolveEabSecrets(requested));
    }

    /**
     * Registering a secret as a binding key delegates a read of its content to the platform, which then performs that
     * read on every newAccount without a caller to authorize. The operator doing the registering must therefore be able
     * to perform that read themselves, which takes both of the permissions the read is gated on: the content permission
     * on the secret, and membership of the vault profile it is sourced from. Checking only the first would let an
     * operator who cannot read a secret still put it in charge of a profile.
     * <p>
     * Every UUID must also name a secret that exists, so a profile cannot advertise externalAccountRequired against a
     * key the platform could never read. Duplicates are folded away; order is not meaningful.
     */
    private List<UUID> resolveEabSecrets(List<UUID> requested) {
        if (requested == null || requested.isEmpty()) {
            return new ArrayList<>();
        }
        List<UUID> distinct = requested.stream().filter(Objects::nonNull).distinct().toList();
        // Before the lookup, so a caller who may not read secrets at all learns nothing about which UUIDs exist.
        authorizationEnforcer
                .enforce(Resource.SECRET, ResourceAction.GET_SECRET_CONTENT,
                        distinct.stream().map(SecuredUUID::fromUUID).toList());

        List<Secret> secrets = secretRepository.findByUuidIn(distinct);
        Set<UUID> found = secrets.stream().map(UniquelyIdentifiedAndAudited::getUuid).collect(Collectors.toSet());
        String missing = distinct
                .stream()
                .filter(secretUuid -> !found.contains(secretUuid))
                .map(UUID::toString)
                .collect(Collectors.joining(", "));
        if (!missing.isEmpty()) {
            throw new ValidationException(
                    ValidationError.create("External Account Binding secrets not found: %s".formatted(missing)));
        }

        authorizationEnforcer
                .enforce(Resource.VAULT_PROFILE, ResourceAction.MEMBERS,
                        secrets
                                .stream()
                                .map(Secret::getSourceVaultProfileUuid)
                                .filter(Objects::nonNull)
                                .distinct()
                                .map(SecuredUUID::fromUUID)
                                .toList());
        return new ArrayList<>(distinct);
    }

    /** An absent value means the default. */
    private static void applyRenewalInfo(AcmeProfile acmeProfile, Boolean enabled, Integer retryAfter) {
        acmeProfile.setRenewalInfoEnabled(Boolean.TRUE.equals(enabled));
        acmeProfile
                .setRenewalInfoRetryAfter(
                        Optional.ofNullable(retryAfter).orElse(AcmeConstants.DEFAULT_RENEWAL_INFO_RETRY_AFTER));
    }

    /**
     * ACME clients agree to terms only when the directory advertises them, so a profile that requires agreement without
     * a terms URL would require nothing; checked on the merged profile so create and partial edit are held to the same
     * rule.
     */
    private static void requireTermsUrlWhenAgreementIsRequired(AcmeProfile acmeProfile) {
        boolean required = Boolean.TRUE.equals(acmeProfile.isRequireTermsOfService());
        boolean hasUrl = acmeProfile.getTermsOfServiceUrl() != null && !acmeProfile.getTermsOfServiceUrl().isBlank();
        if (required && !hasUrl) {
            throw new ValidationException(
                    ValidationError.create("Requiring agreement to the Terms of Service needs a Terms of Service URL"));
        }
    }

    /**
     * The policy as the profile would store it must be one the matcher can act on. Both rules are checked on the merged
     * profile, since an edit can supply the mode alone or the entries alone and neither request sees the other half.
     * <p>
     * Every entry must be able to cover something. An entry that cannot — a value that is not a well-formed name or
     * address literal, a wildcard written where a name belongs, an address asked to match by subdomain — would sit in
     * the policy looking like cover the operator does not have, and would count toward the rule below while
     * pre-authorizing nothing.
     * <p>
     * PREAUTHORIZED_ONLY then refuses every identifier the policy does not cover, so with no entries at all it refuses
     * every order the profile could receive.
     */
    private static void requirePolicyWhenPreauthorizedOnly(AcmeProfile acmeProfile) {
        String unusable = acmeProfile
                .preauthorizedIdentifierList()
                .stream()
                .filter(entry -> !AcmeIdentifierPolicy.isUsable(entry))
                .map(AcmeProfileServiceImpl::describe)
                .collect(Collectors.joining(", "));
        if (!unusable.isEmpty()) {
            throw new ValidationException(ValidationError
                    .create("These pre-authorized identifiers could never match anything: %s".formatted(unusable)));
        }
        if (acmeProfile.effectiveIdentifierAuthorizationMode() == AcmeIdentifierAuthorizationMode.PREAUTHORIZED_ONLY
                && acmeProfile.preauthorizedIdentifierList().isEmpty()) {
            throw new ValidationException(ValidationError
                    .create("preauthorizedOnly needs at least one pre-authorized identifier; to stop the profile "
                            + "accepting orders, disable new orders instead"));
        }
    }

    /** The offending entry named back to the operator as they wrote it, so they can find it in the list they sent. */
    private static String describe(AcmePreauthorizedIdentifierDto entry) {
        if (entry == null) {
            return "(none)";
        }
        return "%s %s (%s)"
                .formatted(entry.getType() == null ? "?" : entry.getType().getCode(), entry.getValue(),
                        entry.getMatchType() == null ? "?" : entry.getMatchType().getCode());
    }

    private AcmeProfileDto mapToDetailDto(AcmeProfile acmeProfile) {
        AcmeProfileDto dto = acmeProfile.mapToDto();
        dto
                .setCustomAttributes(
                        attributeEngine.getObjectCustomAttributesContent(Resource.ACME_PROFILE, acmeProfile.getUuid()));
        if (acmeProfile.getRaProfile() != null) {
            dto
                    .setIssueCertificateAttributes(attributeEngine
                            .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.ACME_PROFILE, acmeProfile.getUuid())
                                    .connector(acmeProfile
                                            .getRaProfile()
                                            .getAuthorityInstanceReference()
                                            .getConnectorUuid())
                                    .operation(AttributeOperation.CERTIFICATE_ISSUE)
                                    .build()));
            dto
                    .setRevokeCertificateAttributes(attributeEngine
                            .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.ACME_PROFILE, acmeProfile.getUuid())
                                    .connector(acmeProfile
                                            .getRaProfile()
                                            .getAuthorityInstanceReference()
                                            .getConnectorUuid())
                                    .operation(AttributeOperation.CERTIFICATE_REVOKE)
                                    .build()));
        }
        if (acmeProfile.getCertificateAssociations() != null) {
            dto
                    .setCertificateAssociations(acmeProfile
                            .getCertificateAssociations()
                            .mapToDto((attributeType, connectorUuid, requestAttributes) -> attributeEngine
                                    .loadResponseAttributes(attributeType, connectorUuid, requestAttributes)));
        }
        return dto;
    }

    private AcmeProfileDto updateAndMapDtoAttributes(AcmeProfile acmeProfile, RaProfile raProfile,
            List<RequestAttribute> issueCertificateAttributes, List<RequestAttribute> revokeCertificateAttributes,
            List<RequestAttribute> customAttributes, SecurityResourceFilter customAttributesFilter)
            throws NotFoundException, AttributeException {
        AcmeProfileDto dto = acmeProfile.mapToDto();
        dto
                .setCustomAttributes(attributeEngine
                        .updateObjectCustomAttributesContent(Resource.ACME_PROFILE, acmeProfile.getUuid(),
                                customAttributes, customAttributesFilter));
        if (raProfile != null) {
            dto
                    .setIssueCertificateAttributes(attributeEngine
                            .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.ACME_PROFILE, acmeProfile.getUuid())
                                    .connector(raProfile.getAuthorityInstanceReference().getConnectorUuid())
                                    .operation(AttributeOperation.CERTIFICATE_ISSUE)
                                    .build(), issueCertificateAttributes));
            dto
                    .setRevokeCertificateAttributes(attributeEngine
                            .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.ACME_PROFILE, acmeProfile.getUuid())
                                    .connector(raProfile.getAuthorityInstanceReference().getConnectorUuid())
                                    .operation(AttributeOperation.CERTIFICATE_REVOKE)
                                    .build(), revokeCertificateAttributes));
        }

        if (acmeProfile.getCertificateAssociations() != null) {
            dto
                    .setCertificateAssociations(acmeProfile
                            .getCertificateAssociations()
                            .mapToDto((attributeType, connectorUuid, requestAttributes) -> attributeEngine
                                    .loadResponseAttributes(attributeType, connectorUuid, requestAttributes)));
        }

        return dto;
    }

    private static ProtocolCertificateAssociations getCertificateAssociation(AcmeProfileEditRequestDto request,
            AcmeProfile acmeProfile) {
        ProtocolCertificateAssociations certificateAssociation = acmeProfile.getCertificateAssociations();
        if (certificateAssociation == null) {
            certificateAssociation = new ProtocolCertificateAssociations();
        }
        certificateAssociation.setOwnerUuid(request.getCertificateAssociations().getOwnerUuid());
        certificateAssociation.setGroupUuids(request.getCertificateAssociations().getGroupUuids());
        certificateAssociation.setCustomAttributes(request.getCertificateAssociations().getCustomAttributes());
        return certificateAssociation;
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.DELETE)
    public void deleteAcmeProfile(SecuredUUID uuid) throws NotFoundException, ValidationException {
        AcmeProfile acmeProfile = getAcmeProfileEntity(uuid);
        deleteAcmeProfile(acmeProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.ENABLE)
    public void enableAcmeProfile(SecuredUUID uuid) throws NotFoundException {
        AcmeProfile acmeProfile = getAcmeProfileEntity(uuid);
        if (acmeProfile.isEnabled() != null && acmeProfile.isEnabled()) {
            throw new ValidationException("ACME Profile is already enabled");
        }
        acmeProfile.setEnabled(true);
        acmeProfileRepository.save(acmeProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.ENABLE)
    public void disableAcmeProfile(SecuredUUID uuid) throws NotFoundException {
        AcmeProfile acmeProfile = getAcmeProfileEntity(uuid);
        if (!acmeProfile.isEnabled()) {
            throw new ValidationException("ACME Profile is already disabled");
        }
        acmeProfile.setEnabled(false);
        acmeProfileRepository.save(acmeProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.ENABLE)
    public void bulkEnableAcmeProfile(List<SecuredUUID> uuids) {
        lockAllTargets(uuids);
        for (SecuredUUID uuid : uuids) {
            try {
                AcmeProfile acmeProfile = getAcmeProfileEntity(uuid);
                if (acmeProfile.isEnabled()) {
                    logger.warn("ACME Profile is already enabled");
                }
                acmeProfile.setEnabled(true);
                acmeProfileRepository.save(acmeProfile);
            } catch (NotFoundException e) {
                logger.warn(e.getMessage());
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.ENABLE)
    public void bulkDisableAcmeProfile(List<SecuredUUID> uuids) {
        lockAllTargets(uuids);
        for (SecuredUUID uuid : uuids) {
            try {
                AcmeProfile acmeProfile = getAcmeProfileEntity(uuid);
                if (acmeProfile.isEnabled() != null && acmeProfile.isEnabled()) {
                    logger.warn("ACME Profile is already disabled");
                }
                acmeProfile.setEnabled(false);
                acmeProfileRepository.save(acmeProfile);
            } catch (NotFoundException e) {
                logger.warn(e.getMessage());
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.DELETE)
    public List<BulkActionMessageDto> bulkDeleteAcmeProfile(List<SecuredUUID> uuids) {
        List<BulkActionMessageDto> messages = new ArrayList<>();
        // The dependent-profile lists are resolved before any lock is taken: the list is a remotely authorized RA
        // profile read, and the locks below must not be held across remote authorization calls.
        Map<UUID, SecuredList<RaProfile>> dependenciesByTarget = new LinkedHashMap<>();
        for (SecuredUUID uuid : uuids) {
            AcmeProfile acmeProfile = null;
            try {
                acmeProfile = getAcmeProfileEntity(uuid);
                dependenciesByTarget.put(uuid.getValue(), associatedRaProfiles(acmeProfile));
            } catch (Exception e) {
                logger.error(e.getMessage());
                messages
                        .add(BulkActionMessageDto
                                .failure(uuid.toString(), acmeProfile != null ? acmeProfile.getName() : "", e,
                                        DELETE_FAILED));
            }
        }
        lockAllTargets(uuids);
        for (SecuredUUID uuid : uuids) {
            if (!dependenciesByTarget.containsKey(uuid.getValue())) {
                continue; // reported above
            }
            AcmeProfile acmeProfile = null;
            try {
                acmeProfile = getAcmeProfileEntity(uuid);
                // The dependencies are re-queried under the locks: an association committed while this batch
                // authorized an earlier target must refuse the item, not fail the delete on the foreign key.
                List<RaProfile> currentDependents = raProfileRepository.findAllByAcmeProfileUuid(uuid.getValue());
                requireNoDependentRaProfiles(currentDependents,
                        dependenciesByTarget.get(uuid.getValue()).getAll().stream().map(RaProfile::getUuid).toList());
                deleteUnderItsLock(acmeProfile);
            } catch (Exception e) {
                logger.error(e.getMessage());
                messages
                        .add(BulkActionMessageDto
                                .failure(uuid.toString(), acmeProfile != null ? acmeProfile.getName() : "", e,
                                        DELETE_FAILED));
            }
        }
        return messages;
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.UPDATE)
    public void updateRaProfile(SecuredUUID uuid, String raProfileUuid) throws NotFoundException {
        AcmeProfile acmeProfile = getAcmeProfileEntity(uuid);
        RaProfile newRaProfile = getX509RaProfile(raProfileUuid);
        acmeProfile = lockedAsItStands(acmeProfile).orElseThrow(() -> new NotFoundException(AcmeProfile.class, uuid));
        acmeProfile.setRaProfile(newRaProfile);
        acmeProfileRepository.save(acmeProfile);
        acmeAccountRepository.updateRaProfileForDefaultAccounts(acmeProfile.getUuid(), newRaProfile.getUuid());
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.DELETE)
    public List<BulkActionMessageDto> bulkForceRemoveACMEProfiles(List<SecuredUUID> uuids) {
        List<BulkActionMessageDto> messages = new ArrayList<>();
        // The associations are resolved and the clear authorized before any lock is taken: the list is a remotely
        // authorized RA profile read and the clear a remotely authorized update, so the locks below must not be held
        // across either of those calls.
        Map<UUID, List<SecuredUUID>> associationsByTarget = new LinkedHashMap<>();
        for (SecuredUUID uuid : uuids) {
            AcmeProfile acmeProfile = null;
            try {
                acmeProfile = getAcmeProfileEntity(uuid);
                List<SecuredUUID> associated = associatedRaProfiles(acmeProfile)
                        .getAll()
                        .stream()
                        .map(UniquelyIdentifiedAndAudited::getSecuredUuid)
                        .toList();
                if (!associated.isEmpty()) {
                    authorizationEnforcer.enforce(Resource.RA_PROFILE, ResourceAction.UPDATE, associated);
                }
                associationsByTarget.put(uuid.getValue(), associated);
            } catch (Exception e) {
                logger.warn(e.getMessage());
                messages
                        .add(BulkActionMessageDto
                                .failure(uuid.toString(), acmeProfile != null ? acmeProfile.getName() : "", e,
                                        DELETE_FAILED));
            }
        }
        lockAllTargets(uuids);
        // The RA profiles that point at a target, locked in UUID order before any of them is cleared: the loop below
        // would reach them in its own order, through the update order of the flush, while the bulk delete of RA
        // profiles deletes these rows in the database's UUID order.
        raProfileRepository.findWithLockByAcmeProfileUuidIn(uuids.stream().map(SecuredUUID::getValue).toList());
        for (SecuredUUID uuid : uuids) {
            if (!associationsByTarget.containsKey(uuid.getValue())) {
                continue; // reported above
            }
            AcmeProfile acmeProfile = null;
            try {
                acmeProfile = getAcmeProfileEntity(uuid);
                // The clear is local work on the rows the database predicate names now, intersected with the
                // profiles authorized in preflight: a profile that moved to another target meanwhile keeps its new
                // activation and stays unlocked here, and one that arrived after preflight is refused below instead
                // of cleared or locked out of order.
                Set<UUID> preauthorized = associationsByTarget
                        .get(uuid.getValue())
                        .stream()
                        .map(SecuredUUID::getValue)
                        .collect(Collectors.toSet());
                List<RaProfile> currentDependents = raProfileRepository.findAllByAcmeProfileUuid(uuid.getValue());
                List<RaProfile> associatedRows = raProfileRepository
                        .findAllByUuidIn(currentDependents
                                .stream()
                                .map(RaProfile::getUuid)
                                .filter(preauthorized::contains)
                                .toList());
                associatedRows.forEach(raProfile -> raProfile.setAcmeProfile(null));
                raProfileRepository.saveAll(associatedRows);
                requireNoDependentRaProfiles(raProfileRepository.findAllByAcmeProfileUuid(uuid.getValue()),
                        preauthorized);
                deleteUnderItsLock(acmeProfile);
            } catch (Exception e) {
                logger.warn(e.getMessage());
                messages
                        .add(BulkActionMessageDto
                                .failure(uuid.toString(), acmeProfile != null ? acmeProfile.getName() : "", e,
                                        DELETE_FAILED));
            }
        }
        return messages;
    }

    /**
     * Row-lock every profile the bulk call changes, in UUID order, before any of them is changed. The loop flushes a
     * change to one profile while it reads the next, so without this the loop takes the profile row locks in the
     * request's order: two bulk calls with overlapping targets would then lock in opposite orders and PostgreSQL would
     * abort one of them, and a delete would hold a profile lock behind the RA profile rows it clears next — while an
     * activation that points at one of those rows waits for that same profile. One fixed order removes both cycles. A
     * target already deleted locks nothing here; the loop reports it per item as before.
     */
    private void lockAllTargets(List<SecuredUUID> uuids) {
        // PostgreSQL's order, as a query that locks several profiles at once orders by its uuid column
        uuids
                .stream()
                .sorted(Comparator.comparing(SecuredUUID::getValue, DATABASE_UUID_ORDER))
                .forEach(uuid -> acmeProfileRepository.findAndLockByUuid(uuid.getValue()));
    }

    @Override
    public NameAndUuidDto getResourceObjectInternal(UUID objectUuid) throws NotFoundException {
        return acmeProfileRepository.findResourceObject(objectUuid, AcmeProfile_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.DETAIL)
    public NameAndUuidDto getResourceObjectExternal(SecuredUUID objectUuid) throws NotFoundException {
        return acmeProfileRepository.findResourceObject(objectUuid.getValue(), AcmeProfile_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.LIST)
    public List<NameAndUuidDto> listResourceObjects(SecurityFilter filter, List<SearchFilterRequestDto> filters,
            PaginationRequestDto pagination) {
        return acmeProfileRepository.listResourceObjects(filter, AcmeProfile_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ACME_PROFILE, action = ResourceAction.UPDATE)
    public void evaluatePermissionChain(SecuredUUID uuid) throws NotFoundException {
        getAcmeProfileEntity(uuid);
        // Since there are is no parent to the ACME Profile, exclusive parent permission evaluation need not be done
    }

    private RaProfile getX509RaProfile(String uuid) throws NotFoundException {
        RaProfile raProfile = raProfileService.getRaProfileEntity(SecuredUUID.fromString(uuid));
        authorityCertificateTypes.requireX509ForProtocol(raProfile);
        return raProfile;
    }

    private AcmeProfile getAcmeProfileEntity(SecuredUUID uuid) throws NotFoundException {
        return acmeProfileRepository.findByUuid(uuid).orElseThrow(() -> new NotFoundException(AcmeProfile.class, uuid));
    }

    /**
     * The profile re-read under the row lock newAccount takes before it binds a default account, so that deciding about
     * the default RA Profile, moving the default accounts and deleting the profile cannot interleave with it or with
     * each other. Taken after the connector and authorization calls, so that no lock is held across them. The copy read
     * before is detached first: a locked read would otherwise hand back that same instance as it was then. Empty when
     * the profile was deleted meanwhile.
     */
    private Optional<AcmeProfile> lockedAsItStands(AcmeProfile acmeProfile) {
        UUID acmeProfileUuid = acmeProfile.getUuid();
        entityManager.detach(acmeProfile);
        return acmeProfileRepository.findAndLockByUuid(acmeProfileUuid);
    }

    private void deleteAcmeProfile(AcmeProfile acmeProfile) {
        deleteAcmeProfile(acmeProfile, associatedRaProfiles(acmeProfile));
    }

    private void deleteAcmeProfile(AcmeProfile acmeProfile, SecuredList<RaProfile> associatedRaProfiles) {
        requireNoDependentRaProfiles(associatedRaProfiles.getAll(),
                associatedRaProfiles.getAll().stream().map(RaProfile::getUuid).toList());
        deleteUnderItsLock(acmeProfile);
    }

    private SecuredList<RaProfile> associatedRaProfiles(AcmeProfile acmeProfile) {
        return raProfileService
                .listRaProfilesAssociatedWithAcmeProfile(acmeProfile.getUuid().toString(), SecurityFilter.create());
    }

    private void requireNoDependentRaProfiles(List<RaProfile> allDependents, Collection<UUID> authorizedUuids) {
        if (!allDependents.isEmpty()) {
            // The count covers every dependent; the names only those the caller's listing scope authorizes, so a
            // caller that may delete the profile but may not list some dependent learns neither its name.
            String names = allDependents
                    .stream()
                    .filter(dependent -> authorizedUuids.contains(dependent.getUuid()))
                    .map(RaProfile::getName)
                    .collect(Collectors.joining(","));
            throw new ValidationException(ValidationError
                    .create(String.format("Dependent RA Profiles (%d): %s", allDependents.size(), names)));
        }
    }

    private void deleteUnderItsLock(AcmeProfile acmeProfile) {
        Optional<AcmeProfile> locked = lockedAsItStands(acmeProfile);
        if (locked.isPresent()) {
            deleteWithItsContent(locked.get());
        }
    }

    private void deleteWithItsContent(AcmeProfile locked) {
        attributeEngine.deleteObjectAttributeContent(Resource.ACME_PROFILE, locked.getUuid());
        commentService.removeObjectComments(Resource.ACME_PROFILE, locked.getUuid());
        acmeProfileRepository.delete(locked);
    }

    @Autowired
    public void setAuthorityCertificateTypes(AuthorityCertificateTypes authorityCertificateTypes) {
        this.authorityCertificateTypes = authorityCertificateTypes;
    }
}

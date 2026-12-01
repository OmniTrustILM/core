package com.otilm.core.service.handler.authority;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.clients.CancelResponses;
import com.otilm.api.exception.ConnectorEntityNotFoundException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ConnectorProblemException;
import com.otilm.api.exception.ConnectorServerException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.interfaces.client.v3.AuthoritySyncApiClient;
import com.otilm.api.interfaces.client.v3.CertificateSyncApiClient;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.DataAttribute;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.error.ErrorCode;
import com.otilm.api.model.connector.v3.authority.AuthorityConnectionResponseDto;
import com.otilm.api.model.connector.v3.authority.CaCertificatesRequestDtoV3;
import com.otilm.api.model.connector.v3.authority.CertificateTypesRequestDtoV3;
import com.otilm.api.model.connector.v3.authority.CvcaRolloverPrepareRequestDtoV3;
import com.otilm.api.model.connector.v3.authority.CvcaRolloverPrepareResponseDto;
import com.otilm.api.model.connector.v3.authority.CvcaRolloverRequestDtoV3;
import com.otilm.api.model.connector.v3.authority.SupportedCertificateTypeDtoV3;
import com.otilm.api.model.connector.v3.certificate.CertificateAttributeListRequestDtoV3;
import com.otilm.api.model.connector.v3.certificate.CertificateDataResponseDto;
import com.otilm.api.model.connector.v3.certificate.CertificateExtension;
import com.otilm.api.model.connector.v3.certificate.CertificateIdentificationRequestDtoV3;
import com.otilm.api.model.connector.v3.certificate.CertificateIdentificationResponseDto;
import com.otilm.api.model.connector.v3.certificate.CertificateOperationCancelRequestDtoV3;
import com.otilm.api.model.connector.v3.certificate.CertificateOperationStatusRequestDtoV3;
import com.otilm.api.model.connector.v3.certificate.CertificateOperationStatusResponseDto;
import com.otilm.api.model.connector.v3.certificate.CertificateRegistrationRequestDtoV3;
import com.otilm.api.model.connector.v3.certificate.CertificateRenewRequestDtoV3;
import com.otilm.api.model.connector.v3.certificate.CertificateRenewalInfoRequestDtoV3;
import com.otilm.api.model.connector.v3.certificate.CertificateRenewalInfoRequestItemDtoV3;
import com.otilm.api.model.connector.v3.certificate.CertificateRenewalInfoResponseDto;
import com.otilm.api.model.connector.v3.certificate.CertificateRequestContent;
import com.otilm.api.model.connector.v3.certificate.CertificateRevocationRequestDtoV3;
import com.otilm.api.model.connector.v3.certificate.CertificateSignRequestDtoV3;
import com.otilm.api.model.connector.v3.certificate.X509RequestContent;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.authority.CertificateRevocationReason;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.v2.ClientCertificateIssueRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRegistrationDto;
import com.otilm.api.model.core.v2.ClientCertificateRenewRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRevocationDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.AttributeVersionHelper;
import com.otilm.core.attribute.engine.OutboundSecretContainment;
import com.otilm.core.attribute.engine.records.ObjectAttributeContent;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.request.RegisterWireBuilder;
import com.otilm.core.certificate.request.RenewContentSeeder;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.exception.ConnectorAcceptedButLocalFailureException;
import com.otilm.core.service.handler.ConnectorCapabilityService;
import com.otilm.core.service.handler.OperationAttributeResolver;
import com.otilm.core.service.v2.ConnectorInternalService;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;

/**
 * Adapter for v3 authority provider connectors. Wraps {@link CertificateSyncApiClient} (v3) and
 * {@link AuthoritySyncApiClient} (v3) via {@link ConnectorApiFactory}.
 *
 * <p>
 * Issue/renew/register: 200 = SYNC_OK, 202 = ASYNC_ACCEPTED. Revoke: 204 = SYNC_NO_CONTENT, 202 = ASYNC_ACCEPTED, 200 =
 * SYNC_OK (meta only). Cancel: 204 = CANCELLED; 422 with OPERATION_PAST_POINT_OF_NO_RETURN = refused; 422 with
 * REGISTRATION_NOT_FOUND or OPERATION_NOT_TRACKED = not tracked. A cancel whose request cannot be prepared throws
 * {@link CancelNotSentException}.
 * </p>
 *
 * <p>
 * Post-acceptance failures (local mapping after 200/202) are wrapped in
 * {@link ConnectorAcceptedButLocalFailureException} — callers must NOT roll back certificate state on this exception.
 * </p>
 */
@Slf4j
@Component
public class AuthorityProviderV3Adapter extends AbstractAuthorityProviderAdapter
        implements
            RegisterCapability,
            CvcaKeyRolloverCapability,
            AsyncOperationCapability {

    private static final Logger logger = LoggerFactory.getLogger(AuthorityProviderV3Adapter.class);

    private final OperationAttributeResolver operationAttributeResolver;
    private final OutboundSecretContainment outboundContainment;
    private final ConnectorCapabilityService capabilityService;

    @Autowired
    public AuthorityProviderV3Adapter(ConnectorInternalService connectorService,
            ConnectorApiFactory connectorApiFactory, AttributeEngine attributeEngine,
            OperationAttributeResolver operationAttributeResolver, OutboundSecretContainment outboundContainment,
            ConnectorCapabilityService capabilityService) {
        super(connectorService, connectorApiFactory, attributeEngine);
        this.operationAttributeResolver = operationAttributeResolver;
        this.outboundContainment = outboundContainment;
        this.capabilityService = capabilityService;
    }

    // ---- AuthorityProviderAdapter ----

    @Override
    public AdapterOperationResult issue(Certificate cert, ClientCertificateIssueRequestDto req)
            throws ConnectorException {
        RaProfile raProfile = cert.getRaProfile();
        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);

        CertificateSignRequestDtoV3 wire = new CertificateSignRequestDtoV3();
        wire.setRequest(cert.getCertificateRequest().getContent());
        wire.setFormat(cert.getCertificateRequest().getCertificateRequestFormat());
        wire.setAttributes(issueAttributesFor(cert, authority));
        wire.setAuthorityAttributes(authorityAttributesFor(authority));
        wire.setRaProfileAttributes(resolvedRaProfileAttributes(raProfile, authority));
        // Replay any meta the connector emitted on a prior register/renew/issue for this cert.
        // Unified meta semantic — connector owns the bag; we forward verbatim. Empty when fresh issuance.
        wire.setMeta(loadMeta(cert, authority));

        return executeWithAcceptanceGuard(CertificateOperation.ISSUE,
                () -> connectorApiFactory.getCertificateApiClientV3(connectorDto).issue(connectorDto, wire),
                this::mapIssueRenewRegisterResponse);
    }

    @Override
    public AdapterOperationResult renew(Certificate oldCert, Certificate newCert, ClientCertificateRenewRequestDto req)
            throws ConnectorException {
        RaProfile raProfile = newCert.getRaProfile();
        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);

        CertificateRenewRequestDtoV3 wire = new CertificateRenewRequestDtoV3();
        if (newCert.getCertificateRequest() != null) {
            wire.setRequest(newCert.getCertificateRequest().getContent());
            wire.setFormat(newCert.getCertificateRequest().getCertificateRequestFormat());
        }
        wire.setExistingCertificate(oldCert.getCertificateContent().getContent());
        if (capabilityService.supports(authority, FeatureFlag.CERTIFICATE_REQUEST_STRUCTURED)) {
            RenewContentSeeder.seed(oldCert, newCert, req).ifPresent(wire::setRequestContent);
        }
        wire.setMeta(loadMeta(oldCert, authority));
        wire.setAttributes(renewAttributesFor(newCert, authority));
        wire.setAuthorityAttributes(authorityAttributesFor(authority));
        wire.setRaProfileAttributes(resolvedRaProfileAttributes(raProfile, authority));

        return executeWithAcceptanceGuard(CertificateOperation.RENEW,
                () -> connectorApiFactory.getCertificateApiClientV3(connectorDto).renew(connectorDto, wire),
                this::mapIssueRenewRegisterResponse);
    }

    @Override
    public AdapterOperationResult revoke(Certificate cert, ClientCertificateRevocationDto req)
            throws ConnectorException {
        RaProfile raProfile = cert.getRaProfile();
        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);

        CertificateRevocationRequestDtoV3 wire = new CertificateRevocationRequestDtoV3();
        wire.setCertificate(cert.getCertificateContent().getContent());
        wire.setReason(req.getReason() != null ? req.getReason() : CertificateRevocationReason.UNSPECIFIED);
        wire.setAttributes(req.getAttributes());
        wire.setMeta(loadMeta(cert, authority));
        wire.setAuthorityAttributes(authorityAttributesFor(authority));
        wire.setRaProfileAttributes(resolvedRaProfileAttributes(raProfile, authority));

        return executeWithAcceptanceGuard(CertificateOperation.REVOKE,
                () -> connectorApiFactory.getCertificateApiClientV3(connectorDto).revoke(connectorDto, wire),
                this::mapRevokeResponse);
    }

    @Override
    public List<MetadataAttribute> identify(RaProfile raProfile, String certificateContent,
            List<RequestAttribute> attributes) throws ValidationException, ConnectorException {
        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);

        // The request and the secrets it carries are read from one snapshot, so an edit while the connector answers
        // cannot drop a protection marker from what was sent.
        List<ObjectAttributeContent> authorityRows = storedAttributeRows(Resource.AUTHORITY, authority.getUuid(),
                authority);
        List<ObjectAttributeContent> raProfileRows = storedAttributeRows(Resource.RA_PROFILE, raProfile.getUuid(),
                authority);
        List<DataAttribute> identifyDefinitions = identifyDefinitions(authority, attributes);
        CertificateIdentificationRequestDtoV3 wire = new CertificateIdentificationRequestDtoV3();
        wire.setCertificate(certificateContent);
        wire.setAttributes(attributes);
        wire.setAuthorityAttributes(resolvedForConnector(authority, authorityRows));
        wire.setRaProfileAttributes(resolvedForConnector(authority, raProfileRows));

        CertificateIdentificationResponseDto response;
        try {
            response = connectorApiFactory.getCertificateApiClientV3(connectorDto).identify(connectorDto, wire);
        } catch (ConnectorProblemException e) {
            throw withoutQuotedSecrets(e,
                    () -> identifySecretsSent(wire, authorityRows, raProfileRows, identifyDefinitions),
                    outboundContainment, IDENTIFICATION);
        }
        return response.getMeta() != null ? response.getMeta() : List.of();
    }

    private Set<String> identifySecretsSent(CertificateIdentificationRequestDtoV3 wire,
            List<ObjectAttributeContent> authorityRows, List<ObjectAttributeContent> raProfileRows,
            List<DataAttribute> identifyDefinitions) {
        Set<String> sentSecrets = new HashSet<>();
        sentSecrets.addAll(secretsSent(outboundContainment, authorityRows, wire.getAuthorityAttributes()));
        sentSecrets.addAll(secretsSent(outboundContainment, raProfileRows, wire.getRaProfileAttributes()));
        sentSecrets.addAll(secretsSent(outboundContainment, List.of(), wire.getAttributes()));
        outboundContainment.recordProtectedOperationValues(identifyDefinitions, wire.getAttributes(), sentSecrets);
        return sentSecrets;
    }

    /** The stored definitions of the identify attributes to send, which the schema check stored before the call. */
    private List<DataAttribute> identifyDefinitions(AuthorityInstanceReference authority,
            List<RequestAttribute> identifyAttributes) {
        if (identifyAttributes == null) {
            return List.of();
        }
        return identifyAttributes
                .stream()
                .map(attribute -> attributeEngine
                        .getDataAttributeDefinitionStrict(authority.getConnectorUuid(), attribute.getUuid(),
                                attribute.getName()))
                .filter(Objects::nonNull)
                .toList();
    }

    @Override
    public List<BaseAttribute> listAuthorityInstanceAttributes(AuthorityInstanceReference authority)
            throws ConnectorException {
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);
        return connectorApiFactory.getAuthorityInstanceApiClientV3(connectorDto).listAuthorityAttributes(connectorDto);
    }

    @Override
    public List<BaseAttribute> listRaProfileAttributes(AuthorityInstanceReference authority) throws ConnectorException {
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);
        List<RequestAttribute> authorityAttributes = authorityAttributesFor(authority);
        List<BaseAttribute> response = connectorApiFactory
                .getAuthorityInstanceApiClientV3(connectorDto)
                .listRaProfileAttributes(connectorDto, authorityAttributes);
        return contained(response, authorityAttributes);
    }

    @Override
    public void validateRaProfileAttributes(AuthorityInstanceReference authority, List<RequestAttribute> attributes) {
        // v3 has no connector-side /validate; the caller validates structurally against the listed
        // definitions (AttributeEngine.validateUpdateDataAttributes) — no connector round-trip.
    }

    @Override
    public List<BaseAttribute> listIssueAttributes(AuthorityInstanceReference authority, RaProfile raProfile)
            throws ConnectorException {
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);
        CertificateAttributeListRequestDtoV3 request = attributeListRequest(authority, raProfile);
        List<BaseAttribute> response = connectorApiFactory
                .getCertificateApiClientV3(connectorDto)
                .listIssueAttributes(connectorDto, request);
        return contained(response, request.getAuthorityAttributes(), request.getRaProfileAttributes());
    }

    @Override
    public List<BaseAttribute> listRevokeAttributes(AuthorityInstanceReference authority, RaProfile raProfile)
            throws ConnectorException {
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);
        CertificateAttributeListRequestDtoV3 request = attributeListRequest(authority, raProfile);
        List<BaseAttribute> response = connectorApiFactory
                .getCertificateApiClientV3(connectorDto)
                .listRevokeAttributes(connectorDto, request);
        return contained(response, request.getAuthorityAttributes(), request.getRaProfileAttributes());
    }

    @Override
    public List<BaseAttribute> listCertificateRequestAttributes(AuthorityInstanceReference authority,
            RaProfile raProfile) throws ConnectorException {
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);
        CertificateAttributeListRequestDtoV3 request = attributeListRequest(authority, raProfile);
        List<BaseAttribute> response = schemaOrEmpty(() -> connectorApiFactory
                .getCertificateApiClientV3(connectorDto)
                .listRequestAttributes(connectorDto, request), "request");
        return contained(response, request.getAuthorityAttributes(), request.getRaProfileAttributes());
    }

    @Override
    public List<BaseAttribute> listRenewAttributes(AuthorityInstanceReference authority, RaProfile raProfile)
            throws ConnectorException {
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);
        CertificateAttributeListRequestDtoV3 request = attributeListRequest(authority, raProfile);
        List<BaseAttribute> response = schemaOrEmpty(() -> connectorApiFactory
                .getCertificateApiClientV3(connectorDto)
                .listRenewAttributes(connectorDto, request), "renew");
        return contained(response, request.getAuthorityAttributes(), request.getRaProfileAttributes());
    }

    @Override
    public List<BaseAttribute> listIdentifyAttributes(AuthorityInstanceReference authority, RaProfile raProfile)
            throws ConnectorException {
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);
        CertificateAttributeListRequestDtoV3 request = attributeListRequest(authority, raProfile);
        List<BaseAttribute> response = schemaOrEmpty(() -> connectorApiFactory
                .getCertificateApiClientV3(connectorDto)
                .listIdentifyAttributes(connectorDto, request), "identify");
        return contained(response, request.getAuthorityAttributes(), request.getRaProfileAttributes());
    }

    @Override
    public Set<CertificateType> listCertificateTypes(AuthorityInstanceReference authority, RaProfile raProfile)
            throws ConnectorException {
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);
        CertificateTypesRequestDtoV3 request = new CertificateTypesRequestDtoV3();
        request.setAuthorityAttributes(authorityAttributesFor(authority));
        request.setRaProfileAttributes(resolvedRaProfileAttributes(raProfile, authority));
        List<SupportedCertificateTypeDtoV3> x509Only = List.of(SupportedCertificateTypeDtoV3.of(CertificateType.X509));
        List<SupportedCertificateTypeDtoV3> listed;
        try {
            listed = offeredOr(() -> {
                try {
                    return connectorApiFactory
                            .getAuthorityInstanceApiClientV3(connectorDto)
                            .listCertificateTypes(connectorDto, request);
                } catch (ValidationException e) {
                    // Only the connector's refusal is turned into a connector failure, whose text is kept from the
                    // caller; a validation error of resolving the attributes above names what the operator has to fix.
                    throw new ConnectorException("Connector refused the certificate types request", e, connectorDto);
                }
            }, x509Only, "the supported certificate types");
        } catch (ConnectorProblemException e) {
            // this operation documents 501 as declining it, whatever error code the problem carries
            if (e.getProblemDetail().getStatus() != HttpStatus.NOT_IMPLEMENTED.value()) {
                throw e;
            }
            listed = x509Only;
        }
        Set<CertificateType> types = EnumSet.noneOf(CertificateType.class);
        listed.forEach(entry -> types.add(entry.getCertificateType()));
        return types.isEmpty() ? EnumSet.of(CertificateType.X509) : types;
    }

    @Override
    public void validateIssueAttributes(AuthorityInstanceReference authority, List<RequestAttribute> attributes) {
        // v3 has no connector-side /validate; the caller validates structurally against the listed
        // definitions (AttributeEngine.validateUpdateDataAttributes) — no connector round-trip.
    }

    @Override
    public void validateRevokeAttributes(AuthorityInstanceReference authority, List<RequestAttribute> attributes) {
        // v3 has no connector-side /validate — see validateIssueAttributes.
    }

    @Override
    public List<MetadataAttribute> checkAuthorityConnection(AuthorityInstanceReference authority,
            List<RequestAttribute> attributes) throws ValidationException, ConnectorException {
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);
        AuthorityConnectionResponseDto response = connectorApiFactory
                .getAuthorityInstanceApiClientV3(connectorDto)
                .checkAuthorityConnection(connectorDto, attributes)
                .getBody();
        return response == null || response.getMetadata() == null ? List.of() : response.getMetadata();
    }

    @Override
    public List<AdapterOperationResult> getCaCertificates(AuthorityInstanceReference authority, RaProfile raProfile)
            throws ConnectorException {
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);
        CaCertificatesRequestDtoV3 request = new CaCertificatesRequestDtoV3();
        request.setRaProfileAttributes(resolvedRaProfileAttributes(raProfile, authority));
        request.setAuthorityAttributes(authorityAttributesFor(authority));
        List<CertificateDataResponseDto> certificates = connectorApiFactory
                .getAuthorityInstanceApiClientV3(connectorDto)
                .getCaCertificates(connectorDto, request)
                .getCertificates();
        return certificates == null
                ? List.of()
                : certificates
                        .stream()
                        .map(cert -> AdapterOperationResult
                                .syncOk(cert.getCertificateData(), cert.getMeta(), cert.getCertificateType()))
                        .toList();
    }

    // ---- CVCA key rollover ----

    @Override
    public CvcaRolloverPrepareResponseDto prepareCvcaRollover(AuthorityInstanceReference authority, RaProfile raProfile,
            String cvcaCertificate, String nextHolderReference) throws ConnectorException {
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);
        CvcaRolloverPrepareRequestDtoV3 request = new CvcaRolloverPrepareRequestDtoV3();
        request.setRaProfileAttributes(resolvedRaProfileAttributes(raProfile, authority));
        request.setAuthorityAttributes(authorityAttributesFor(authority));
        request.setCvcaCertificate(cvcaCertificate);
        request.setNextHolderReference(nextHolderReference);
        return connectorApiFactory
                .getAuthorityInstanceApiClientV3(connectorDto)
                .prepareCvcaRollover(connectorDto, request);
    }

    @Override
    public void activateCvcaRollover(AuthorityInstanceReference authority, RaProfile raProfile, String cvcaCertificate,
            List<MetadataAttribute> meta) throws ConnectorException {
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);
        connectorApiFactory
                .getAuthorityInstanceApiClientV3(connectorDto)
                .activateCvcaRollover(connectorDto, rolloverRequest(authority, raProfile, cvcaCertificate, meta));
    }

    @Override
    public void cancelCvcaRollover(AuthorityInstanceReference authority, RaProfile raProfile, String cvcaCertificate,
            List<MetadataAttribute> meta) throws ConnectorException {
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);
        connectorApiFactory
                .getAuthorityInstanceApiClientV3(connectorDto)
                .cancelCvcaRollover(connectorDto, rolloverRequest(authority, raProfile, cvcaCertificate, meta));
    }

    private CvcaRolloverRequestDtoV3 rolloverRequest(AuthorityInstanceReference authority, RaProfile raProfile,
            String cvcaCertificate, List<MetadataAttribute> meta) throws ConnectorException {
        CvcaRolloverRequestDtoV3 request = new CvcaRolloverRequestDtoV3();
        request.setRaProfileAttributes(resolvedRaProfileAttributes(raProfile, authority));
        request.setAuthorityAttributes(authorityAttributesFor(authority));
        request.setCvcaCertificate(cvcaCertificate);
        request.setMeta(meta == null || meta.isEmpty() ? null : meta);
        return request;
    }

    // ---- RegisterCapability ----

    @Override
    public List<BaseAttribute> listRegisterAttributes(AuthorityInstanceReference authority, RaProfile raProfile)
            throws ConnectorException {
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);
        CertificateAttributeListRequestDtoV3 request = attributeListRequest(authority, raProfile);
        List<BaseAttribute> response = connectorApiFactory
                .getCertificateApiClientV3(connectorDto)
                .listRegisterAttributes(connectorDto, request);
        return contained(response, request.getAuthorityAttributes(), request.getRaProfileAttributes());
    }

    /**
     * Fail closed if the connector echoed back a secret Core expanded into the request. Applied to the seven
     * attribute-list responses only (RA-profile, issue, revoke, register, request, renew, identify): they flow to the
     * operator's attribute-selection UI and are fetched pre-commitment (read-only), so refusing on an echo is safe.
     * <p>
     * The operation responses are deliberately NOT scanned — issue/renew/revoke/register/issueRegistered return
     * certificate data plus a connector-owned {@code meta} bag (also returned by {@code pollStatus}) that Core persists
     * and shows operators. That {@code meta} is connector-controlled, but the connector is the legitimate holder of the
     * resolved secret (an echo is no new disclosure to an untrusted party), and — unlike the read-only list fetch —
     * failing closed after the connector has already committed the operation would diverge Core's state from the
     * connector's. {@code cancel} returns no connector content.
     */
    @SafeVarargs
    private List<BaseAttribute> contained(List<BaseAttribute> response, List<RequestAttribute>... sentAttributes) {
        Set<String> expandedSecrets = new HashSet<>();
        for (List<RequestAttribute> attributes : sentAttributes) {
            outboundContainment.recordExpandedSecretsFromRequest(attributes, expandedSecrets);
        }
        outboundContainment.assertNoExpandedSecretOutbound(response, expandedSecrets);
        return response;
    }

    @Override
    public AdapterOperationResult register(Certificate cert, ClientCertificateRegistrationDto req,
            X509RequestContent identityContent) throws ConnectorException {
        RaProfile raProfile = cert.getRaProfile();
        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);

        // The orchestrator projects the identity once (structured csrAttributes or the flat fields) and passes
        // it as identityContent; the flat build below is a defensive fallback for callers supplying no content.
        X509RequestContent content;
        if (identityContent != null) {
            content = identityContent;
        } else {
            String subjectDn = req != null ? req.getSubjectDn() : null;
            String subjectAltName = req != null ? req.getSubjectAltName() : null;
            List<CertificateExtension> extensions = req != null ? req.getExtensions() : null;
            content = RegisterWireBuilder.buildContent(subjectDn, subjectAltName, extensions);
        }
        boolean structured = capabilityService.supports(authority, FeatureFlag.CERTIFICATE_REQUEST_STRUCTURED);
        CertificateRegistrationRequestDtoV3 wire = RegisterWireBuilder.buildRegistration(content, structured);
        if (req != null) {
            wire.setAttributes(req.getAttributes());
        }
        wire.setAuthorityAttributes(authorityAttributesFor(authority));
        wire.setRaProfileAttributes(resolvedRaProfileAttributes(raProfile, authority));

        return executeWithAcceptanceGuard(CertificateOperation.REGISTER,
                () -> connectorApiFactory.getCertificateApiClientV3(connectorDto).register(connectorDto, wire),
                this::mapIssueRenewRegisterResponse);
    }

    @Override
    public AdapterOperationResult issueRegistered(Certificate cert, List<MetadataAttribute> replayMeta,
            CertificateRequestContent requestContent) throws ConnectorException {
        RaProfile raProfile = cert.getRaProfile();
        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);

        CertificateSignRequestDtoV3 wire = new CertificateSignRequestDtoV3();
        // Forward the CSR intact to preserve proof-of-possession.
        wire.setRequest(cert.getCertificateRequest().getContent());
        wire.setFormat(cert.getCertificateRequest().getCertificateRequestFormat());
        wire.setAttributes(issueAttributesFor(cert, authority));
        wire.setAuthorityAttributes(authorityAttributesFor(authority));
        wire.setRaProfileAttributes(resolvedRaProfileAttributes(raProfile, authority));
        // Replay the binding's CA handle; fall back to stored meta when the binding carried none.
        wire.setMeta(replayMeta != null && !replayMeta.isEmpty() ? replayMeta : loadMeta(cert, authority));
        wire.setRequestContent(requestContent);

        return executeWithAcceptanceGuard(CertificateOperation.ISSUE,
                () -> connectorApiFactory.getCertificateApiClientV3(connectorDto).issue(connectorDto, wire),
                this::mapIssueRenewRegisterResponse);
    }

    /**
     * Asks the connector for the renewal information of the certificates. Nothing is thrown: a connector that does not
     * advertise the feature, or answers 404 or 501 for it, yields {@link RenewalInfoCallResult.Suspend}; any other
     * failure, including a response that cannot be read, yields {@link RenewalInfoCallResult.BackOff}.
     */
    public RenewalInfoCallResult renewalInfo(AuthorityInstanceReference authority, RaProfile raProfile,
            List<RenewalInfoItem> items) {
        String authorityName = authority.getName();
        try {
            if (!capabilityService.supports(authority, FeatureFlag.CERTIFICATE_RENEWAL_INFO)) {
                return new RenewalInfoCallResult.Suspend(authorityName,
                        "The connector does not advertise renewal information");
            }
            ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);
            CertificateRenewalInfoRequestDtoV3 wire = new CertificateRenewalInfoRequestDtoV3();
            wire.setCertificates(items.stream().map(AuthorityProviderV3Adapter::renewalInfoItem).toList());
            wire.setAuthorityAttributes(authorityAttributesFor(authority));
            wire.setRaProfileAttributes(resolvedRaProfileAttributes(raProfile, authority));
            CertificateRenewalInfoResponseDto response = connectorApiFactory
                    .getCertificateApiClientV3(connectorDto)
                    .renewalInfo(connectorDto, wire);
            return new RenewalInfoCallResult.Answered(response);
        } catch (ConnectorEntityNotFoundException e) {
            return new RenewalInfoCallResult.Suspend(authorityName,
                    "The connector does not serve renewal information (404)");
        } catch (ConnectorProblemException e) {
            return renewalInfoProblem(authorityName, e);
        } catch (ConnectorServerException e) {
            if (e.getHttpStatus() == HttpStatus.NOT_IMPLEMENTED) {
                return new RenewalInfoCallResult.Suspend(authorityName,
                        "The connector does not serve renewal information (501)");
            }
            return new RenewalInfoCallResult.BackOff("Connector error with status " + e.getHttpStatus());
        } catch (ConnectorException | RuntimeException e) {
            // A response that cannot be deserialised fails here too.
            String failure = e.getClass().getSimpleName();
            logger
                    .debug("Renewal information request to the connector of authority {} failed: {}", authorityName,
                            failure);
            return new RenewalInfoCallResult.BackOff("Renewal information request failed: " + failure);
        }
    }

    private static RenewalInfoCallResult renewalInfoProblem(String authorityName, ConnectorProblemException e) {
        ErrorCode code = e.getProblemDetail().getErrorCode();
        int status = e.getProblemDetail().getStatus();
        boolean notServed = code == ErrorCode.OPERATION_NOT_SUPPORTED || status == HttpStatus.NOT_IMPLEMENTED.value()
                || status == HttpStatus.NOT_FOUND.value() && (code == null || code == ErrorCode.RESOURCE_NOT_FOUND);
        if (notServed) {
            return new RenewalInfoCallResult.Suspend(authorityName,
                    "The connector does not serve renewal information (" + status + ")");
        }
        if (status == HttpStatus.UNPROCESSABLE_CONTENT.value()) {
            logger.error("Connector of authority {} refused the renewal information request as invalid", authorityName);
        }
        return new RenewalInfoCallResult.BackOff("Connector refused the request with status " + status);
    }

    private static CertificateRenewalInfoRequestItemDtoV3 renewalInfoItem(RenewalInfoItem item) {
        CertificateRenewalInfoRequestItemDtoV3 wireItem = new CertificateRenewalInfoRequestItemDtoV3();
        wireItem.setReference(item.reference());
        wireItem.setCertificate(item.certificate());
        wireItem.setMeta(item.meta());
        return wireItem;
    }

    // ---- AsyncOperationCapability ----

    @Override
    public StatusPollResult pollStatus(Certificate cert, CertificateOperation op) throws ConnectorException {
        RaProfile raProfile = cert.getRaProfile();
        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        ApiClientConnectorInfo connectorDto = connectorForApiClient(authority);

        List<ObjectAttributeContent> authorityRows = storedAttributeRows(Resource.AUTHORITY, authority.getUuid(),
                authority);
        List<ObjectAttributeContent> raProfileRows = storedAttributeRows(Resource.RA_PROFILE, raProfile.getUuid(),
                authority);
        CertificateOperationStatusRequestDtoV3 wire = new CertificateOperationStatusRequestDtoV3();
        wire.setMeta(loadMeta(cert, authority));
        try {
            wire.setAuthorityAttributes(resolvedForConnector(authority, authorityRows));
            wire.setRaProfileAttributes(resolvedForConnector(authority, raProfileRows));
        } catch (ValidationException e) {
            // The poll runs on the listener thread, which recovers only from ConnectorException — and that catch is
            // the sole path by which a failing poll fails the certificate out on its last attempt. An unchecked
            // exception escapes it, and the poll row it leaves behind is re-enqueued by the sweeper indefinitely.
            // The request-scoped callers of the resolver want the 422 this would otherwise carry; this one cannot use
            // it, since no caller here renders a response.
            throw new ConnectorException("Unable to resolve stored attribute references for the " + op + " status poll",
                    e);
        }

        CertificateSyncApiClient v3Client = connectorApiFactory.getCertificateApiClientV3(connectorDto);
        CertificateOperationStatusResponseDto resp = switch (op) {
            case ISSUE, RENEW -> v3Client.getIssueStatus(connectorDto, wire);
            case REVOKE -> v3Client.getRevokeStatus(connectorDto, wire);
            case REGISTER -> v3Client.getRegisterStatus(connectorDto, wire);
        };
        boolean reasonQuotesSentSecret = resp.getReason() != null
                && reasonQuotesSentSecret(resp.getReason(), cert, authority, wire, authorityRows, raProfileRows);
        return new StatusPollResult(resp.getStatus(), resp.getCertificateData(), resp.getMeta(), resp.getReason(),
                reasonQuotesSentSecret);
    }

    /**
     * Whether the connector's reason quotes a secret it was sent. The connector has already answered, so a failure to
     * read what was sent must not lose its answer: the reason is then kept from the requester instead.
     */
    private boolean reasonQuotesSentSecret(String reason, Certificate cert, AuthorityInstanceReference authority,
            CertificateOperationStatusRequestDtoV3 wire, List<ObjectAttributeContent> authorityRows,
            List<ObjectAttributeContent> raProfileRows) {
        try {
            return OutboundSecretContainment
                    .quotesAny(reason, secretsSentFor(cert, authority, wire, authorityRows, raProfileRows));
        } catch (RuntimeException e) {
            logger
                    .warn("Could not read the secrets sent for certificate {}; its status reason is kept from the requester",
                            cert.getUuid(), e);
            return true;
        }
    }

    /**
     * The secret values the connector holds for the certificate's operation: those the status poll sent, and the
     * certificate's issue attributes, which the issue sent. Each counts its resolved secret content and the plain
     * value, numbers included, of every attribute its stored row keeps encrypted, which is sent without the mark that
     * would tell it from a public value. A number matching benign text only keeps the reason from the requester.
     */
    private Set<String> secretsSentFor(Certificate cert, AuthorityInstanceReference authority,
            CertificateOperationStatusRequestDtoV3 wire, List<ObjectAttributeContent> authorityRows,
            List<ObjectAttributeContent> raProfileRows) {
        Set<String> sentSecrets = new HashSet<>();
        recordSentSecrets(authorityRows, wire.getAuthorityAttributes(), sentSecrets);
        recordSentSecrets(raProfileRows, wire.getRaProfileAttributes(), sentSecrets);
        List<ObjectAttributeContent> issueRows = attributeEngine
                .getStoredObjectDataAttributesContent(issueAttributesInfo(cert, authority));
        recordSentSecrets(issueRows, AttributeVersionHelper.toRequestAttributes(issueRows), sentSecrets);
        return sentSecrets;
    }

    private void recordSentSecrets(List<ObjectAttributeContent> storedRows, List<RequestAttribute> sent,
            Set<String> sentSecrets) {
        sentSecrets.addAll(secretsSent(outboundContainment, storedRows, sent));
    }

    private List<RequestAttribute> resolvedForConnector(AuthorityInstanceReference authority,
            List<ObjectAttributeContent> storedRows) throws ConnectorException {
        return operationAttributeResolver
                .resolveForConnectorRequestAsSystem(authority.getConnectorUuid(),
                        AttributeVersionHelper.toRequestAttributes(storedRows));
    }

    @Override
    public CancelResult cancel(Certificate cert, CertificateOperation op) throws ConnectorException {
        RaProfile raProfile = cert.getRaProfile();
        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        ApiClientConnectorInfo connectorDto;
        CertificateOperationCancelRequestDtoV3 wire;
        try {
            connectorDto = connectorForApiClient(authority);
            wire = cancelRequest(cert, raProfile, authority);
        } catch (ConnectorException | RuntimeException e) {
            throw new CancelNotSentException(e);
        }

        CertificateSyncApiClient v3Client = connectorApiFactory.getCertificateApiClientV3(connectorDto);
        try {
            ResponseEntity<Void> response = switch (op) {
                case ISSUE, RENEW -> v3Client.cancelIssue(connectorDto, wire);
                case REVOKE -> v3Client.cancelRevoke(connectorDto, wire);
                case REGISTER -> v3Client.cancelRegister(connectorDto, wire);
            };
            CancelResponses.requireConfirmed(response);
            return new CancelResult(CancelOutcome.CANCELLED);
        } catch (ConnectorProblemException e) {
            ErrorCode code = e.getProblemDetail() != null ? e.getProblemDetail().getErrorCode() : null;
            int status = e.getProblemDetail() != null ? e.getProblemDetail().getStatus() : 0;
            // The v3 cancel contract defines 404/422 for not-tracked and 422 for past-point-of-no-return. The client
            // keeps the transport status on a problem document, so a code carried by any other status (a 503 from a
            // gateway, say) is no answer from the connector and must stay unconfirmed.
            if (code == ErrorCode.OPERATION_PAST_POINT_OF_NO_RETURN
                    && status == HttpStatus.UNPROCESSABLE_CONTENT.value()) {
                return new CancelResult(CancelOutcome.REFUSED_PAST_POINT_OF_NO_RETURN);
            }
            if (ConnectorOperationErrorCodes.isOperationNotTracked(code)
                    && (status == HttpStatus.NOT_FOUND.value() || status == HttpStatus.UNPROCESSABLE_CONTENT.value())) {
                return new CancelResult(CancelOutcome.NOT_TRACKED);
            }
            throw e;
        }
    }

    // ---- private helpers ----

    private CertificateOperationCancelRequestDtoV3 cancelRequest(Certificate cert, RaProfile raProfile,
            AuthorityInstanceReference authority) throws ConnectorException {
        CertificateOperationCancelRequestDtoV3 wire = new CertificateOperationCancelRequestDtoV3();
        wire.setMeta(loadMeta(cert, authority));
        wire.setAuthorityAttributes(authorityAttributesFor(authority));
        wire.setRaProfileAttributes(resolvedRaProfileAttributes(raProfile, authority));
        return wire;
    }

    @FunctionalInterface
    private interface OptionalCall<T> {
        T get() throws ConnectorException;
    }

    /**
     * Resolves "connector does not offer this schema" to an empty list.
     * <p>
     * <b>Not-offered signals:</b> HTTP 404 (endpoint absent), {@code OPERATION_NOT_SUPPORTED}, a bare 501, and an empty
     * response body. Keyed on status because connectors are polyglot and a problem body is not guaranteed. A 404 that
     * does carry a problem body counts only with no error code or {@code RESOURCE_NOT_FOUND} — what a connector's
     * catch-all route answers; a more specific 404 code means the connector served the endpoint.
     * <p>
     * <b>Everything else propagates</b> — auth failures, other 5xx, communication failures, malformed bodies. Silently
     * emptying a schema the connector does have would drop attributes the CA requires.
     * <p>
     * <b>Consequence for validation:</b> an empty resolution also means required-attribute enforcement is off for that
     * operation; the merge/validate callers compensate by rejecting supplied values against an empty schema.
     */
    private List<BaseAttribute> schemaOrEmpty(OptionalCall<List<BaseAttribute>> call, String operation)
            throws ConnectorException {
        return offeredOr(call, List.of(), "the " + operation + " attribute schema");
    }

    /**
     * Runs a call to an optional connector operation and resolves "not offered" to the fallback. The not-offered
     * signals are the ones {@link #schemaOrEmpty} documents; everything else propagates.
     */
    private <T> T offeredOr(OptionalCall<T> call, T fallback, String subject) throws ConnectorException {
        try {
            T response = call.get();
            if (response == null) {
                log.debug("Connector returned empty body for {}; resolving the fallback", subject);
                return fallback;
            }
            return response;
        } catch (ConnectorEntityNotFoundException e) {
            log.debug("Optional endpoint for {} not served by connector (404); resolving the fallback", subject);
            return fallback;
        } catch (ConnectorProblemException e) {
            ErrorCode code = e.getProblemDetail().getErrorCode();
            if (code == ErrorCode.OPERATION_NOT_SUPPORTED) {
                log.debug("Connector declines to offer {} (OPERATION_NOT_SUPPORTED); resolving the fallback", subject);
                return fallback;
            }
            if (e.getProblemDetail().getStatus() == HttpStatus.NOT_FOUND.value()
                    && (code == null || code == ErrorCode.RESOURCE_NOT_FOUND)) {
                // A connector that serves the endpoint but reports a missing resource the same way lands here too. Its
                // text is not logged: it may repeat the attributes of the request, which can hold credentials.
                log
                        .debug("Connector answered 404 {} for {}; treating it as not offered and resolving the fallback",
                                code == null ? "with no error code" : code, subject);
                return fallback;
            }
            throw e;
        } catch (ConnectorServerException e) {
            if (e.getHttpStatus() == HttpStatus.NOT_IMPLEMENTED) {
                log.debug("Connector answered bare 501 for {}; resolving the fallback", subject);
                return fallback;
            }
            throw e;
        }
    }

    @FunctionalInterface
    private interface ConnectorCall {
        ResponseEntity<CertificateDataResponseDto> call() throws ConnectorException;
    }

    /**
     * Runs a v3 connector call and maps the response, applying the post-acceptance failure rule: once the connector
     * returns 2xx, a failure in the local mapping is surfaced as {@link ConnectorAcceptedButLocalFailureException}
     * (callers must NOT roll back state). Connector-side failures (the call itself throwing) propagate unchanged.
     */
    private AdapterOperationResult executeWithAcceptanceGuard(CertificateOperation op, ConnectorCall call,
            Function<ResponseEntity<CertificateDataResponseDto>, AdapterOperationResult> mapper)
            throws ConnectorException {
        boolean connectorAccepted = false;
        try {
            ResponseEntity<CertificateDataResponseDto> response = call.call();
            connectorAccepted = response.getStatusCode().is2xxSuccessful();
            return mapper.apply(response);
        } catch (ConnectorException e) {
            throw e;
        } catch (RuntimeException e) {
            if (connectorAccepted) {
                throw new ConnectorAcceptedButLocalFailureException(
                        "Connector accepted " + op.name().toLowerCase() + " but local mapping failed", e);
            }
            throw e;
        }
    }

    private List<RequestAttribute> issueAttributesFor(Certificate cert, AuthorityInstanceReference authority) {
        return attributeEngine.getRequestObjectDataAttributesContent(issueAttributesInfo(cert, authority));
    }

    private static ObjectAttributeContentInfo issueAttributesInfo(Certificate cert,
            AuthorityInstanceReference authority) {
        return ObjectAttributeContentInfo
                .builder(Resource.CERTIFICATE, cert.getUuid())
                .connector(authority.getConnectorUuid())
                .operation(AttributeOperation.CERTIFICATE_ISSUE)
                .build();
    }

    /**
     * Renew-operation attributes persisted on the successor by the service layer. Renew and rekey both persist under
     * {@code CERTIFICATE_RENEW} — rekey is a renew at the authority — which is why {@code renew}'s unused request-DTO
     * parameter stays unused: the values arrive via the engine for both paths.
     */
    private List<RequestAttribute> renewAttributesFor(Certificate cert, AuthorityInstanceReference authority) {
        return attributeEngine
                .getRequestObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE, cert.getUuid())
                        .connector(authority.getConnectorUuid())
                        .operation(AttributeOperation.CERTIFICATE_RENEW)
                        .build());
    }

    /**
     * v3 connectors are stateless, so stored authority/ra-profile attributes carry CREDENTIAL/RESOURCE (incl. SECRET)
     * references the connector cannot resolve itself.
     * <p>
     * <b>Resolution:</b> Core inlines them via {@link OperationAttributeResolver} (see its Javadoc for the
     * system-identity trust model).
     * <p>
     * <b>v2:</b> unchanged — the base adapter's non-dereferencing helpers still serve the stateful v2 path.
     */
    private List<RequestAttribute> authorityAttributesFor(AuthorityInstanceReference authority)
            throws ConnectorException {
        List<RequestAttribute> stored = attributeEngine
                .getRequestObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.AUTHORITY, authority.getUuid())
                        .connector(authority.getConnectorUuid())
                        .build());
        return operationAttributeResolver.resolveForConnectorRequestAsSystem(authority.getConnectorUuid(), stored);
    }

    private List<RequestAttribute> resolvedRaProfileAttributes(RaProfile raProfile,
            AuthorityInstanceReference authority) throws ConnectorException {
        return operationAttributeResolver
                .resolveForConnectorRequestAsSystem(authority.getConnectorUuid(),
                        raProfileAttributesFor(raProfile, authority));
    }

    /**
     * Builds the body for the three v3 attribute-list endpoints (issue/revoke/register). Both attribute blobs are
     * required so the stateless connector can identify the upstream CA AND scope the returned schema to a specific RA
     * profile. {@code raProfile} may be null only for authority-wide listing flows that don't exist today — callers go
     * through the operator controller which always carries a profile.
     */
    private CertificateAttributeListRequestDtoV3 attributeListRequest(AuthorityInstanceReference authority,
            RaProfile raProfile) throws ConnectorException {
        CertificateAttributeListRequestDtoV3 dto = new CertificateAttributeListRequestDtoV3();
        dto.setAuthorityAttributes(authorityAttributesFor(authority));
        dto.setRaProfileAttributes(raProfile != null ? resolvedRaProfileAttributes(raProfile, authority) : List.of());
        return dto;
    }

    private AdapterOperationResult mapIssueRenewRegisterResponse(ResponseEntity<CertificateDataResponseDto> response) {
        CertificateDataResponseDto body = response.getBody();
        int status = response.getStatusCode().value();
        if (status == 202) {
            return AdapterOperationResult.asyncAccepted(body != null ? body.getMeta() : null);
        }
        if (status == 200) {
            return AdapterOperationResult
                    .syncOk(body != null ? body.getCertificateData() : null, body != null ? body.getMeta() : null,
                            body != null ? body.getCertificateType() : null);
        }
        throw new IllegalStateException("Unexpected v3 status: " + status);
    }

    private AdapterOperationResult mapRevokeResponse(ResponseEntity<CertificateDataResponseDto> response) {
        CertificateDataResponseDto body = response.getBody();
        int status = response.getStatusCode().value();
        if (status == 204) {
            return AdapterOperationResult.syncNoContent();
        }
        if (status == 202) {
            return AdapterOperationResult.asyncAccepted(body != null ? body.getMeta() : null);
        }
        if (status == 200) {
            return AdapterOperationResult
                    .syncOk(body != null ? body.getCertificateData() : null, body != null ? body.getMeta() : null,
                            body != null ? body.getCertificateType() : null);
        }
        throw new IllegalStateException("Unexpected v3 revoke status: " + status);
    }
}

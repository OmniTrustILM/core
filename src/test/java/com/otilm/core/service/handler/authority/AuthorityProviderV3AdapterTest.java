package com.otilm.core.service.handler.authority;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.exception.ConnectionServiceException;
import com.otilm.api.exception.ConnectorCommunicationException;
import com.otilm.api.exception.ConnectorEntityNotFoundException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ConnectorProblemException;
import com.otilm.api.exception.ConnectorServerException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.interfaces.client.v3.AuthoritySyncApiClient;
import com.otilm.api.interfaces.client.v3.CertificateSyncApiClient;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.content.data.ProtectionLevel;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.MetadataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.BaseAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.IntegerAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.ObjectAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.ResourceObjectContent;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.data.ResourceSecretContentData;
import com.otilm.api.model.common.error.ErrorCode;
import com.otilm.api.model.common.error.ProblemDetailExtended;
import com.otilm.api.model.connector.secrets.content.ApiKeySecretContent;
import com.otilm.api.model.connector.v3.authority.AuthorityConnectionResponseDto;
import com.otilm.api.model.connector.v3.authority.CaCertificatesRequestDtoV3;
import com.otilm.api.model.connector.v3.authority.CaCertificatesResponseDto;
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
import com.otilm.api.model.connector.v3.certificate.CertificateOperationStatus;
import com.otilm.api.model.connector.v3.certificate.CertificateOperationStatusRequestDtoV3;
import com.otilm.api.model.connector.v3.certificate.CertificateOperationStatusResponseDto;
import com.otilm.api.model.connector.v3.certificate.CertificateRegistrationRequestDtoV3;
import com.otilm.api.model.connector.v3.certificate.CertificateRenewRequestDtoV3;
import com.otilm.api.model.connector.v3.certificate.CertificateRevocationRequestDtoV3;
import com.otilm.api.model.connector.v3.certificate.CertificateSignRequestDtoV3;
import com.otilm.api.model.connector.v3.certificate.RequestedExtension;
import com.otilm.api.model.connector.v3.certificate.X509RequestContent;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.authority.CertificateRevocationReason;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.certificate.GeneralNameType;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.api.model.core.oid.ExtensionValueEncoding;
import com.otilm.api.model.core.oid.OidCategory;
import com.otilm.api.model.core.v2.ClientCertificateIssueRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRegistrationDto;
import com.otilm.api.model.core.v2.ClientCertificateRenewRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRevocationDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.OutboundSecretContainment;
import com.otilm.core.attribute.engine.OutboundSecretLeakException;
import com.otilm.core.attribute.engine.records.ObjectAttributeContent;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.X509CertificateRequestEntity;
import com.otilm.core.exception.ConnectorAcceptedButLocalFailureException;
import com.otilm.core.oid.OidHandler;
import com.otilm.core.oid.OidRecord;
import com.otilm.core.service.handler.ConnectorCapabilityService;
import com.otilm.core.service.handler.OperationAttributeResolver;
import com.otilm.core.service.v2.ConnectorInternalService;
import com.otilm.core.util.CertificateTestUtil;
import com.otilm.core.util.SecretEncodingVersion;
import com.otilm.core.util.SecretLeakProbe;
import com.otilm.core.util.SecretsUtil;
import java.net.URI;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CertificateRequestEntityBuilder.aCertificateRequest;
import static com.otilm.core.util.builders.DataAttributeV3Builder.aDataAttribute;
import static com.otilm.core.util.builders.RequestAttributeV3Builder.aCustomAttribute;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Named.named;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthorityProviderV3AdapterTest {

    private static final String TEST_APPLICATION_ENCRYPTION_KEY = "test123";

    @Mock
    ConnectorInternalService connectorService;
    @Mock
    ConnectorApiFactory connectorApiFactory;
    @Mock
    AttributeEngine attributeEngine;
    @Mock
    OperationAttributeResolver operationAttributeResolver;
    @Spy
    OutboundSecretContainment outboundContainment = new OutboundSecretContainment(new ObjectMapper());
    @Mock
    ConnectorCapabilityService capabilityService;

    @InjectMocks
    AuthorityProviderV3Adapter adapter;

    // The register dual-wire tests render the flat subject DN, which resolves RDN codes via the process-wide OidHandler
    // cache.
    private static Map<String, OidRecord> savedRdnCache;

    @BeforeAll
    static void snapshotAndSeedRdnCache() {
        Map<String, OidRecord> existing = OidHandler.getOidCache(OidCategory.RDN_ATTRIBUTE_TYPE);
        savedRdnCache = existing == null ? null : new HashMap<>(existing);
        OidHandler.cacheOidCategory(OidCategory.RDN_ATTRIBUTE_TYPE, new HashMap<>());
        OidHandler
                .cacheOid(OidCategory.RDN_ATTRIBUTE_TYPE, "2.5.4.3",
                        OidRecord.builder().displayName("Common Name").code("CN").build());
        OidHandler
                .cacheOid(OidCategory.RDN_ATTRIBUTE_TYPE, "2.5.4.10",
                        OidRecord.builder().displayName("Organization").code("O").build());
    }

    @AfterAll
    static void restoreRdnCache() {
        OidHandler
                .cacheOidCategory(OidCategory.RDN_ATTRIBUTE_TYPE,
                        savedRdnCache != null ? savedRdnCache : new HashMap<>());
    }

    @Mock
    CertificateSyncApiClient certClientV3;
    @Mock
    AuthoritySyncApiClient authorityClientV3;

    private ApiClientConnectorInfo connectorInfo;
    private AuthorityInstanceReference authority;
    private RaProfile raProfile;
    private Certificate cert;
    private Certificate oldCert;

    @BeforeEach
    void setUp() throws NotFoundException, java.security.NoSuchAlgorithmException {
        UUID connectorUuid = UUID.randomUUID();

        connectorInfo = mock(ApiClientConnectorInfo.class);
        authority = new AuthorityInstanceReference();
        authority.setUuid(UUID.randomUUID());
        authority.setConnectorUuid(connectorUuid);
        authority.setAuthorityInstanceUuid("auth-instance-uuid");

        raProfile = new RaProfile();
        raProfile.setUuid(UUID.randomUUID());
        raProfile.setAuthorityInstanceReference(authority);

        X509CertificateRequestEntity certRequest = aCertificateRequest().build();
        certRequest.setContent("dGVzdGNzcg=="); // "testcsr" Base64

        CertificateContent certContent = new CertificateContent();
        certContent.setContent("dGVzdGNlcnQ="); // "testcert" Base64

        cert = aCertificate().build();
        cert.setUuid(UUID.randomUUID());
        cert.setRaProfile(raProfile);
        cert.setCertificateRequest(certRequest);
        cert.setCertificateContent(certContent);

        CertificateContent oldCertContent = new CertificateContent();
        oldCertContent.setContent("b2xkY2VydA=="); // "oldcert" Base64

        oldCert = aCertificate().build();
        oldCert.setUuid(UUID.randomUUID());
        oldCert.setRaProfile(raProfile);
        oldCert.setCertificateContent(oldCertContent);

        lenient().when(connectorService.getConnectorForApiClient(connectorUuid)).thenReturn(connectorInfo);
        lenient().when(connectorApiFactory.getCertificateApiClientV3(connectorInfo)).thenReturn(certClientV3);
        lenient()
                .when(connectorApiFactory.getAuthorityInstanceApiClientV3(connectorInfo))
                .thenReturn(authorityClientV3);
        lenient().when(attributeEngine.getRequestObjectDataAttributesContent(any())).thenReturn(List.of());
        lenient().when(attributeEngine.getMetadataAttributesDefinitionContent(any())).thenReturn(List.of());
    }

    // ---- capability markers ----

    @Test
    void implementsRegisterCapability() {
        assertInstanceOf(RegisterCapability.class, adapter);
    }

    @Test
    void implementsAsyncOperationCapability() {
        assertInstanceOf(AsyncOperationCapability.class, adapter);
    }

    // ---- issue: 200 -> SYNC_OK ----

    @Test
    void issueMaps200ToSyncOk() throws ConnectorException {
        CertificateDataResponseDto body = new CertificateDataResponseDto();
        body.setCertificateData("issuedCert==");
        when(certClientV3.issue(eq(connectorInfo), any(CertificateSignRequestDtoV3.class)))
                .thenReturn(ResponseEntity.ok(body));

        AdapterOperationResult result = adapter.issue(cert, new ClientCertificateIssueRequestDto());

        assertEquals(AdapterOperationOutcome.SYNC_OK, result.outcome());
        assertEquals("issuedCert==", result.certificateData());
        assertFalse(result.isAsync());
    }

    // ---- issue: request attributes scoped to the ISSUE operation (parity with V2) ----

    @Test
    void issueLoadsCertificateRequestAttributesScopedToIssueOperation() throws ConnectorException {
        CertificateDataResponseDto body = new CertificateDataResponseDto();
        body.setCertificateData("issuedCert==");
        when(certClientV3.issue(eq(connectorInfo), any(CertificateSignRequestDtoV3.class)))
                .thenReturn(ResponseEntity.ok(body));

        adapter.issue(cert, new ClientCertificateIssueRequestDto());

        // The certificate-scoped attribute load must carry operation=CERTIFICATE_ISSUE, otherwise the
        // engine returns unscoped attributes. (Other captured calls are AUTHORITY/RA_PROFILE-scoped.)
        ArgumentCaptor<ObjectAttributeContentInfo> captor = ArgumentCaptor.forClass(ObjectAttributeContentInfo.class);
        verify(attributeEngine, atLeastOnce()).getRequestObjectDataAttributesContent(captor.capture());
        ObjectAttributeContentInfo certScoped = captor
                .getAllValues()
                .stream()
                .filter(info -> info.objectType() == Resource.CERTIFICATE)
                .findFirst()
                .orElseThrow(() -> new AssertionError("no CERTIFICATE-scoped attribute load during issue"));
        assertEquals(AttributeOperation.CERTIFICATE_ISSUE, certScoped.operation());
    }

    // ---- operation path dereferences stored authority/ra-profile references (incl. SECRET) ----

    @Test
    void issueDereferencesAuthorityAndRaProfileAttributesForConnectorRequest() throws Exception {
        // On the v3 operation path the stored authority + ra-profile attributes carry references (e.g. an OAuth-client
        // SECRET) a stateless connector cannot resolve. Each must be resolved via OperationAttributeResolver and land
        // on its OWN wire field — distinct stubs prove authority-scoped -> authorityAttributes and ra-profile-scoped
        // -> raProfileAttributes, not crossed.
        UUID connectorUuid = authority.getConnectorUuid();
        List<RequestAttribute> storedAuthority = List.of(mock(RequestAttribute.class));
        List<RequestAttribute> storedRaProfile = List.of(mock(RequestAttribute.class));
        List<RequestAttribute> resolvedAuthority = List.of(mock(RequestAttribute.class));
        List<RequestAttribute> resolvedRaProfile = List.of(mock(RequestAttribute.class));
        when(attributeEngine
                .getRequestObjectDataAttributesContent(
                        argThat(info -> info != null && info.objectType() == Resource.AUTHORITY)))
                .thenReturn(storedAuthority);
        when(attributeEngine
                .getRequestObjectDataAttributesContent(
                        argThat(info -> info != null && info.objectType() == Resource.RA_PROFILE)))
                .thenReturn(storedRaProfile);
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(connectorUuid, storedAuthority))
                .thenReturn(resolvedAuthority);
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(connectorUuid, storedRaProfile))
                .thenReturn(resolvedRaProfile);
        when(certClientV3.issue(eq(connectorInfo), any(CertificateSignRequestDtoV3.class)))
                .thenReturn(ResponseEntity.ok(new CertificateDataResponseDto()));

        adapter.issue(cert, new ClientCertificateIssueRequestDto());

        ArgumentCaptor<CertificateSignRequestDtoV3> wireCaptor = ArgumentCaptor
                .forClass(CertificateSignRequestDtoV3.class);
        verify(certClientV3).issue(eq(connectorInfo), wireCaptor.capture());
        CertificateSignRequestDtoV3 wire = wireCaptor.getValue();
        assertSame(resolvedAuthority, wire.getAuthorityAttributes(),
                "authorityAttributes must carry the resolved authority-scoped list");
        assertSame(resolvedRaProfile, wire.getRaProfileAttributes(),
                "raProfileAttributes must carry the resolved ra-profile-scoped list");
    }

    @Test
    void listIssueAttributesDereferencesAuthorityAndRaProfileAttributes() throws Exception {
        UUID connectorUuid = authority.getConnectorUuid();
        List<RequestAttribute> storedAuthority = List.of(mock(RequestAttribute.class));
        List<RequestAttribute> storedRaProfile = List.of(mock(RequestAttribute.class));
        List<RequestAttribute> resolvedAuthority = List.of(mock(RequestAttribute.class));
        List<RequestAttribute> resolvedRaProfile = List.of(mock(RequestAttribute.class));
        when(attributeEngine
                .getRequestObjectDataAttributesContent(
                        argThat(info -> info != null && info.objectType() == Resource.AUTHORITY)))
                .thenReturn(storedAuthority);
        when(attributeEngine
                .getRequestObjectDataAttributesContent(
                        argThat(info -> info != null && info.objectType() == Resource.RA_PROFILE)))
                .thenReturn(storedRaProfile);
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(connectorUuid, storedAuthority))
                .thenReturn(resolvedAuthority);
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(connectorUuid, storedRaProfile))
                .thenReturn(resolvedRaProfile);
        when(certClientV3.listIssueAttributes(eq(connectorInfo), any(CertificateAttributeListRequestDtoV3.class)))
                .thenReturn(List.of());

        adapter.listIssueAttributes(authority, raProfile);

        ArgumentCaptor<CertificateAttributeListRequestDtoV3> dtoCaptor = ArgumentCaptor
                .forClass(CertificateAttributeListRequestDtoV3.class);
        verify(certClientV3).listIssueAttributes(eq(connectorInfo), dtoCaptor.capture());
        CertificateAttributeListRequestDtoV3 dto = dtoCaptor.getValue();
        assertSame(resolvedAuthority, dto.getAuthorityAttributes(),
                "the attribute-list request must carry the resolved authority-scoped attributes, not crossed");
        assertSame(resolvedRaProfile, dto.getRaProfileAttributes(),
                "the attribute-list request must carry the resolved ra-profile-scoped attributes, not crossed");
    }

    @Test
    void listIssueAttributesFailsClosedWhenConnectorEchoesResolvedSecret() throws Exception {
        UUID connectorUuid = authority.getConnectorUuid();
        ResourceObjectContent secretContent = new ResourceObjectContent();
        secretContent.setData(new ResourceSecretContentData("u", "n", new ApiKeySecretContent("s3cr3t-token")));
        RequestAttribute resolvedSecret = new RequestAttributeV3(UUID.randomUUID(), "oauthClient",
                AttributeContentType.RESOURCE, List.<BaseAttributeContentV3<?>>of(secretContent));
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(eq(connectorUuid), any()))
                .thenReturn(List.of(resolvedSecret));

        DataAttributeV3 echoed = new DataAttributeV3();
        echoed.setName("caUrl");
        echoed.setContent(List.of(new StringAttributeContentV3("s3cr3t-token")));
        when(certClientV3.listIssueAttributes(eq(connectorInfo), any(CertificateAttributeListRequestDtoV3.class)))
                .thenReturn(List.<BaseAttribute>of(echoed));

        assertThrows(OutboundSecretLeakException.class, () -> adapter.listIssueAttributes(authority, raProfile),
                "a connector echoing a resolved secret into the attribute list must fail closed");
    }

    // ---- issue: 202 -> ASYNC_ACCEPTED ----

    @Test
    void issueMaps202ToAsyncAccepted() throws ConnectorException {
        CertificateDataResponseDto body = new CertificateDataResponseDto();
        List<MetadataAttribute> trackingMeta = List.of();
        body.setMeta(trackingMeta);
        when(certClientV3.issue(eq(connectorInfo), any(CertificateSignRequestDtoV3.class)))
                .thenReturn(ResponseEntity.status(202).body(body));

        AdapterOperationResult result = adapter.issue(cert, new ClientCertificateIssueRequestDto());

        assertEquals(AdapterOperationOutcome.ASYNC_ACCEPTED, result.outcome());
        assertTrue(result.isAsync());
        assertNull(result.certificateData());
    }

    // ---- issue: post-acceptance local failure -> ConnectorAcceptedButLocalFailureException ----

    @Test
    void issueWrapsConnectorAcceptedLocalFailure() throws ConnectorException {
        // After a 200 the connector has accepted, so a later local mapping failure must be wrapped
        // rather than propagated as a plain failure (no rollback of an accepted operation).
        @SuppressWarnings("unchecked")
        ResponseEntity<CertificateDataResponseDto> faultyResponse = mock(ResponseEntity.class);
        org.springframework.http.HttpStatus okStatus = org.springframework.http.HttpStatus.OK;
        when(faultyResponse.getStatusCode()).thenReturn(okStatus);
        CertificateDataResponseDto faultyBody = spy(new CertificateDataResponseDto());
        doThrow(new RuntimeException("synthetic local failure")).when(faultyBody).getCertificateData();
        when(faultyResponse.getBody()).thenReturn(faultyBody);
        when(certClientV3.issue(eq(connectorInfo), any(CertificateSignRequestDtoV3.class))).thenReturn(faultyResponse);

        assertThrows(ConnectorAcceptedButLocalFailureException.class,
                () -> adapter.issue(cert, new ClientCertificateIssueRequestDto()));
    }

    // ---- issue: pre-acceptance connector failure propagates raw (no acceptance guard wrap) ----

    @Test
    void issuePropagatesRawFailureWhenConnectorCallItselfThrows() throws ConnectorException {
        // The connector never accepted, so the failure must propagate unchanged rather than be wrapped.
        RuntimeException connectorFailure = new RuntimeException("connector unreachable");
        when(certClientV3.issue(eq(connectorInfo), any(CertificateSignRequestDtoV3.class))).thenThrow(connectorFailure);

        ClientCertificateIssueRequestDto request = new ClientCertificateIssueRequestDto();
        RuntimeException thrown = assertThrows(RuntimeException.class, () -> adapter.issue(cert, request));
        assertSame(connectorFailure, thrown);
    }

    // ---- revoke: 200 -> SYNC_OK ----

    @Test
    void revokeMaps200ToSyncOk() throws ConnectorException {
        CertificateDataResponseDto body = new CertificateDataResponseDto();
        body.setMeta(List.of());
        when(certClientV3.revoke(eq(connectorInfo), any())).thenReturn(ResponseEntity.status(200).body(body));

        AdapterOperationResult result = adapter.revoke(cert, new ClientCertificateRevocationDto());

        assertEquals(AdapterOperationOutcome.SYNC_OK, result.outcome());
    }

    // ---- revoke: 202 -> ASYNC_ACCEPTED ----

    @Test
    void revokeMaps202ToAsyncAccepted() throws ConnectorException {
        when(certClientV3.revoke(eq(connectorInfo), any())).thenReturn(ResponseEntity.status(202).build());

        AdapterOperationResult result = adapter.revoke(cert, new ClientCertificateRevocationDto());

        assertEquals(AdapterOperationOutcome.ASYNC_ACCEPTED, result.outcome());
        assertTrue(result.isAsync());
    }

    // ---- revoke: 204 -> SYNC_NO_CONTENT ----

    @Test
    void revokeMaps204ToSyncNoContent() throws ConnectorException {
        when(certClientV3.revoke(eq(connectorInfo), any())).thenReturn(ResponseEntity.noContent().build());

        AdapterOperationResult result = adapter.revoke(cert, new ClientCertificateRevocationDto());

        assertEquals(AdapterOperationOutcome.SYNC_NO_CONTENT, result.outcome());
        assertNull(result.certificateData());
    }

    @Test
    void revokeDefaultsNullReasonToUnspecified() throws ConnectorException {
        when(certClientV3.revoke(eq(connectorInfo), any())).thenReturn(ResponseEntity.noContent().build());

        adapter.revoke(cert, new ClientCertificateRevocationDto());

        ArgumentCaptor<CertificateRevocationRequestDtoV3> captor = ArgumentCaptor
                .forClass(CertificateRevocationRequestDtoV3.class);
        verify(certClientV3).revoke(eq(connectorInfo), captor.capture());
        assertEquals(CertificateRevocationReason.UNSPECIFIED, captor.getValue().getReason());
    }

    // ---- identify ----

    @Test
    void identifyDelegatesToV3ClientAndReturnsMeta() throws ConnectorException {
        CertificateIdentificationResponseDto response = new CertificateIdentificationResponseDto();
        List<MetadataAttribute> meta = List.of(mock(MetadataAttribute.class));
        response.setMeta(meta);
        when(certClientV3.identify(eq(connectorInfo), any(CertificateIdentificationRequestDtoV3.class)))
                .thenReturn(response);

        List<MetadataAttribute> result = adapter.identify(raProfile, "dGVzdGNlcnQ=", List.of());

        assertSame(meta, result);
        ArgumentCaptor<CertificateIdentificationRequestDtoV3> captor = ArgumentCaptor
                .forClass(CertificateIdentificationRequestDtoV3.class);
        verify(certClientV3).identify(eq(connectorInfo), captor.capture());
        assertEquals("dGVzdGNlcnQ=", captor.getValue().getCertificate());
    }

    @Test
    void identifyNormalizesNullMetaToEmptyList() throws ConnectorException {
        when(certClientV3.identify(eq(connectorInfo), any(CertificateIdentificationRequestDtoV3.class)))
                .thenReturn(new CertificateIdentificationResponseDto());

        assertEquals(List.of(), adapter.identify(raProfile, "dGVzdGNlcnQ=", List.of()));
    }

    @Test
    void identifyPutsAttributesOnTheWire() throws ConnectorException {
        List<RequestAttribute> identifyValues = List.of(new RequestAttributeV3());
        when(certClientV3.identify(eq(connectorInfo), any(CertificateIdentificationRequestDtoV3.class)))
                .thenReturn(new CertificateIdentificationResponseDto());

        adapter.identify(raProfile, "dGVzdGNlcnQ=", identifyValues);

        ArgumentCaptor<CertificateIdentificationRequestDtoV3> wire = ArgumentCaptor
                .forClass(CertificateIdentificationRequestDtoV3.class);
        verify(certClientV3).identify(eq(connectorInfo), wire.capture());
        assertEquals(identifyValues, wire.getValue().getAttributes());
    }

    @Test
    void replacesConnectorWords_whenIdentifyRefusalQuotesASentSecret() throws Exception {
        // given
        var sentSecret = "s3cr3t-account-key";
        resolveAttributesToSecret(sentSecret);
        when(certClientV3.identify(eq(connectorInfo), any(CertificateIdentificationRequestDtoV3.class)))
                .thenThrow(identifyRefusal("the account key " + sentSecret + " is not registered"));

        // when
        ThrowingCallable identify = () -> adapter.identify(raProfile, "dGVzdGNlcnQ=", List.of());

        // then
        assertThatThrownBy(identify).isInstanceOfSatisfying(ConnectorProblemException.class, e -> {
            assertThat(e.getProblemDetail().getDetail()).doesNotContain(sentSecret);
            assertThat(e.getProblemDetail().getErrorCode()).isEqualTo(ErrorCode.RESOURCE_NOT_FOUND);
        });
    }

    @ParameterizedTest
    @MethodSource("encryptedIdentifyValues")
    void replacesConnectorWords_whenIdentifyRefusalQuotesAnEncryptedIdentifyValue(AttributeContentType contentType,
            BaseAttributeContentV3<?> encryptedContent, String quotedValue) throws Exception {
        // given
        var identifyDefinitionUuid = UUID.randomUUID();
        var identifyDefinition = aDataAttribute().withUuid(identifyDefinitionUuid).withName("agentSecret").build();
        identifyDefinition.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);
        when(attributeEngine
                .getDataAttributeDefinitionStrict(authority.getConnectorUuid(), identifyDefinitionUuid, "agentSecret"))
                .thenReturn(identifyDefinition);
        List<RequestAttribute> identifyValues = List
                .of(new RequestAttributeV3(identifyDefinitionUuid, "agentSecret", contentType,
                        List.<BaseAttributeContentV3<?>>of(encryptedContent)));
        when(certClientV3.identify(eq(connectorInfo), any(CertificateIdentificationRequestDtoV3.class)))
                .thenThrow(identifyRefusal("agent secret " + quotedValue + " is unknown"));

        // when
        ThrowingCallable identify = () -> adapter.identify(raProfile, "dGVzdGNlcnQ=", identifyValues);

        // then
        assertThatThrownBy(identify)
                .isInstanceOfSatisfying(ConnectorProblemException.class,
                        e -> assertThat(e.getProblemDetail().getDetail()).doesNotContain(quotedValue));
    }

    @Test
    void keepsConnectorDetail_whenIdentifyRefusalQuotesAPublicIdentifyValue() throws Exception {
        // given
        var publicIdentifyValue = "agent-42";
        var identifyDefinitionUuid = UUID.randomUUID();
        when(attributeEngine
                .getDataAttributeDefinitionStrict(authority.getConnectorUuid(), identifyDefinitionUuid,
                        "agentReference"))
                .thenReturn(aDataAttribute().withUuid(identifyDefinitionUuid).withName("agentReference").build());
        List<RequestAttribute> identifyValues = List
                .of(aCustomAttribute()
                        .withUuid(identifyDefinitionUuid)
                        .withName("agentReference")
                        .withStringContent(publicIdentifyValue)
                        .build());
        var refusal = identifyRefusal("agent " + publicIdentifyValue + " is unknown");
        when(certClientV3.identify(eq(connectorInfo), any(CertificateIdentificationRequestDtoV3.class)))
                .thenThrow(refusal);

        // when
        ThrowingCallable identify = () -> adapter.identify(raProfile, "dGVzdGNlcnQ=", identifyValues);

        // then
        assertThatThrownBy(identify).isSameAs(refusal);
    }

    @Test
    void logsNoSecret_whenSecretsSentForIdentifyCannotBeRead() throws Exception {
        // given
        var sentSecret = "s3cr3t-account-key";
        doThrow(new IllegalStateException("could not read " + sentSecret,
                new IllegalArgumentException("value " + sentSecret)))
                .when(outboundContainment)
                .recordExpandedSecretsFromRequest(any(), any());
        when(certClientV3.identify(eq(connectorInfo), any(CertificateIdentificationRequestDtoV3.class)))
                .thenThrow(identifyRefusal("its issuing CA certificate could not be obtained"));

        // when
        ThrowingCallable identify = () -> adapter.identify(raProfile, "dGVzdGNlcnQ=", List.of());

        // then
        try (SecretLeakProbe probe = SecretLeakProbe.capture()) {
            assertThatThrownBy(identify).isInstanceOf(ConnectorProblemException.class);
            SecretLeakProbe.assertNoneReveals(probe.logged(), sentSecret);
        }
    }

    @Test
    void replacesConnectorWords_whenAnEncryptedValueSentForIdentifyIsRemovedBeforeTheAnswer() throws Exception {
        // given
        var encryptedValue = "upstream-api-password";
        ObjectAttributeContent encryptedRow = sealedRow("apiPassword", encryptedValue);
        var raProfileEdited = new AtomicBoolean();
        lenient().when(attributeEngine.getStoredObjectDataAttributesContent(any())).thenReturn(List.of());
        doAnswer(invocation -> raProfileEdited.get() ? List.of() : List.of(encryptedRow))
                .when(attributeEngine)
                .getStoredObjectDataAttributesContent(
                        argThat(info -> info != null && info.objectType() == Resource.RA_PROFILE));
        RequestAttribute resolvedPlain = new RequestAttributeV3(encryptedRow.uuid(), encryptedRow.name(),
                AttributeContentType.STRING,
                List.<BaseAttributeContentV3<?>>of(new StringAttributeContentV3(encryptedValue)));
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(eq(authority.getConnectorUuid()), any()))
                .thenReturn(List.of(resolvedPlain));
        when(certClientV3.identify(eq(connectorInfo), any(CertificateIdentificationRequestDtoV3.class)))
                .thenAnswer(invocation -> {
                    raProfileEdited.set(true);
                    throw identifyRefusal("login with " + encryptedValue + " refused");
                });

        // when
        ThrowingCallable identify = () -> adapter.identify(raProfile, "dGVzdGNlcnQ=", List.of());

        // then
        assertThatThrownBy(identify)
                .isInstanceOfSatisfying(ConnectorProblemException.class,
                        e -> assertThat(e.getProblemDetail().getDetail()).doesNotContain(encryptedValue));
    }

    @Test
    void keepsConnectorDetail_whenIdentifyRefusalQuotesNoSentSecret() throws Exception {
        // given
        resolveAttributesToSecret("s3cr3t-account-key");
        var refusal = identifyRefusal("its issuing CA certificate could not be obtained; add it to the authority");
        when(certClientV3.identify(eq(connectorInfo), any(CertificateIdentificationRequestDtoV3.class)))
                .thenThrow(refusal);

        // when
        ThrowingCallable identify = () -> adapter.identify(raProfile, "dGVzdGNlcnQ=", List.of());

        // then
        assertThatThrownBy(identify).isSameAs(refusal);
    }

    @Test
    void replacesConnectorWords_whenSecretsSentForIdentifyCannotBeRead() throws Exception {
        // given
        var connectorReason = "its issuing CA certificate could not be obtained; add it to the authority";
        doThrow(new IllegalStateException("sent attributes unreadable"))
                .when(outboundContainment)
                .recordExpandedSecretsFromRequest(any(), any());
        when(certClientV3.identify(eq(connectorInfo), any(CertificateIdentificationRequestDtoV3.class)))
                .thenThrow(identifyRefusal(connectorReason));

        // when
        ThrowingCallable identify = () -> adapter.identify(raProfile, "dGVzdGNlcnQ=", List.of());

        // then
        assertThatThrownBy(identify)
                .isInstanceOfSatisfying(ConnectorProblemException.class,
                        e -> assertThat(e.getProblemDetail().getDetail()).doesNotContain(connectorReason));
    }

    // ---- getCaCertificates ----

    @Test
    void getCaCertificatesDelegatesToV3ClientAndMapsCertificates() throws ConnectorException {
        CertificateDataResponseDto chainCert = new CertificateDataResponseDto();
        chainCert.setCertificateData("chainCert==");
        List<MetadataAttribute> meta = List.of(mock(MetadataAttribute.class));
        chainCert.setMeta(meta);
        chainCert.setCertificateType(CertificateType.X509);
        CaCertificatesResponseDto response = new CaCertificatesResponseDto();
        response.setCertificates(List.of(chainCert));
        when(authorityClientV3.getCaCertificates(eq(connectorInfo), any(CaCertificatesRequestDtoV3.class)))
                .thenReturn(response);

        List<AdapterOperationResult> result = adapter.getCaCertificates(authority, raProfile);

        assertEquals(1, result.size());
        assertEquals(AdapterOperationOutcome.SYNC_OK, result.get(0).outcome());
        assertEquals("chainCert==", result.get(0).certificateData());
        assertSame(meta, result.get(0).meta());
        assertEquals(CertificateType.X509, result.get(0).certificateType());
    }

    @Test
    void getCaCertificatesCarriesResolvedAttributesOnWire() throws ConnectorException {
        UUID connectorUuid = authority.getConnectorUuid();
        List<RequestAttribute> storedAuthority = List.of(mock(RequestAttribute.class));
        List<RequestAttribute> storedRaProfile = List.of(mock(RequestAttribute.class));
        List<RequestAttribute> resolvedAuthority = List.of(mock(RequestAttribute.class));
        List<RequestAttribute> resolvedRaProfile = List.of(mock(RequestAttribute.class));
        when(attributeEngine
                .getRequestObjectDataAttributesContent(
                        argThat(info -> info != null && info.objectType() == Resource.AUTHORITY)))
                .thenReturn(storedAuthority);
        when(attributeEngine
                .getRequestObjectDataAttributesContent(
                        argThat(info -> info != null && info.objectType() == Resource.RA_PROFILE)))
                .thenReturn(storedRaProfile);
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(connectorUuid, storedAuthority))
                .thenReturn(resolvedAuthority);
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(connectorUuid, storedRaProfile))
                .thenReturn(resolvedRaProfile);
        CaCertificatesResponseDto response = new CaCertificatesResponseDto();
        response.setCertificates(List.of());
        when(authorityClientV3.getCaCertificates(eq(connectorInfo), any(CaCertificatesRequestDtoV3.class)))
                .thenReturn(response);

        adapter.getCaCertificates(authority, raProfile);

        ArgumentCaptor<CaCertificatesRequestDtoV3> captor = ArgumentCaptor.forClass(CaCertificatesRequestDtoV3.class);
        verify(authorityClientV3).getCaCertificates(eq(connectorInfo), captor.capture());
        assertSame(resolvedRaProfile, captor.getValue().getRaProfileAttributes(),
                "raProfileAttributes must carry the resolved ra-profile-scoped list");
        assertSame(resolvedAuthority, captor.getValue().getAuthorityAttributes(),
                "authorityAttributes must carry the resolved authority-scoped list");
    }

    @Test
    void getCaCertificatesNormalizesNullCertificatesToEmptyList() throws ConnectorException {
        when(authorityClientV3.getCaCertificates(eq(connectorInfo), any(CaCertificatesRequestDtoV3.class)))
                .thenReturn(new CaCertificatesResponseDto());

        assertEquals(List.of(), adapter.getCaCertificates(authority, raProfile));
    }

    // ---- register: delegates to v3 /register ----

    @Test
    void registerCallsRegisterEndpoint() throws ConnectorException {
        CertificateDataResponseDto body = new CertificateDataResponseDto();
        body.setMeta(List.of());
        when(certClientV3.register(eq(connectorInfo), any())).thenReturn(ResponseEntity.ok(body));

        AdapterOperationResult result = adapter.register(cert, new ClientCertificateRegistrationDto(), null);

        assertEquals(AdapterOperationOutcome.SYNC_OK, result.outcome());
        verify(certClientV3).register(eq(connectorInfo), any());
    }

    // ---- register: dual wire (structured vs flat) ----

    private ClientCertificateRegistrationDto registrationRequest() {
        ClientCertificateRegistrationDto req = new ClientCertificateRegistrationDto();
        req.setSubjectDn("CN=device-7,O=Acme");
        req.setSubjectAltName("DNS:device-7.acme.test");
        CertificateExtension eku = new CertificateExtension();
        eku.setOid("2.5.29.37");
        eku.setCritical(false);
        eku.setValueBase64("MAoGCCsGAQUFBwMB");
        req.setExtensions(List.of(eku));
        return req;
    }

    private CertificateRegistrationRequestDtoV3 registerAndCaptureWire(ClientCertificateRegistrationDto req)
            throws ConnectorException {
        CertificateDataResponseDto body = new CertificateDataResponseDto();
        body.setMeta(List.of());
        when(certClientV3.register(eq(connectorInfo), any())).thenReturn(ResponseEntity.ok(body));

        adapter.register(cert, req, null);

        ArgumentCaptor<CertificateRegistrationRequestDtoV3> captor = ArgumentCaptor
                .forClass(CertificateRegistrationRequestDtoV3.class);
        verify(certClientV3).register(eq(connectorInfo), captor.capture());
        return captor.getValue();
    }

    @Test
    void registerCarriesStructuredContentWhenConnectorAdvertisesIt() throws ConnectorException {
        when(capabilityService.supports(authority, FeatureFlag.CERTIFICATE_REQUEST_STRUCTURED)).thenReturn(true);

        CertificateRegistrationRequestDtoV3 wire = registerAndCaptureWire(registrationRequest());

        assertInstanceOf(X509RequestContent.class, wire.getRequestContent());
        X509RequestContent content = (X509RequestContent) wire.getRequestContent();
        assertEquals("device-7", content.getSubject().get(0).getValue());
        assertEquals(1, content.getExtensions().size());
        // extensions ride the structured wire only — no duplicate flat source
        assertNull(wire.getExtensions());
    }

    @Test
    void registerStillRendersFlatAnchorOnStructuredWire() throws ConnectorException {
        when(capabilityService.supports(authority, FeatureFlag.CERTIFICATE_REQUEST_STRUCTURED)).thenReturn(true);

        CertificateRegistrationRequestDtoV3 wire = registerAndCaptureWire(registrationRequest());

        assertEquals("O=Acme,CN=device-7", wire.getSubjectDn());
        assertEquals("DNS:device-7.acme.test", wire.getSubjectAltName());
    }

    @Test
    void registerFallsBackToFlatWireWhenStructuredNotAdvertised() throws ConnectorException {
        when(capabilityService.supports(authority, FeatureFlag.CERTIFICATE_REQUEST_STRUCTURED)).thenReturn(false);

        CertificateRegistrationRequestDtoV3 wire = registerAndCaptureWire(registrationRequest());

        assertNull(wire.getRequestContent());
        assertEquals("O=Acme,CN=device-7", wire.getSubjectDn());
        assertEquals("DNS:device-7.acme.test", wire.getSubjectAltName());
        assertEquals(1, wire.getExtensions().size());
        assertEquals("2.5.29.37", wire.getExtensions().get(0).getOid());
    }

    @Test
    void registerForwardsRegisterAttributesAndScopedBlobs() throws ConnectorException {
        ClientCertificateRegistrationDto req = registrationRequest();
        req.setAttributes(List.of());

        CertificateRegistrationRequestDtoV3 wire = registerAndCaptureWire(req);

        assertNotNull(wire.getAttributes());
        assertNotNull(wire.getAuthorityAttributes());
        assertNotNull(wire.getRaProfileAttributes());
    }

    // ---- register: forwards the orchestrator's pre-built identity content ----

    @Test
    void registerForwardsPreBuiltIdentityContentVerbatim() throws ConnectorException {
        // Structured csrAttributes are projected by the orchestrator and handed in as identityContent; the adapter
        // must forward it onto the structured wire without re-projecting.
        when(capabilityService.supports(authority, FeatureFlag.CERTIFICATE_REQUEST_STRUCTURED)).thenReturn(true);
        X509RequestContent projected = new X509RequestContent();

        CertificateDataResponseDto body = new CertificateDataResponseDto();
        body.setMeta(List.of());
        when(certClientV3.register(eq(connectorInfo), any())).thenReturn(ResponseEntity.ok(body));

        adapter.register(cert, new ClientCertificateRegistrationDto(), projected);

        ArgumentCaptor<CertificateRegistrationRequestDtoV3> captor = ArgumentCaptor
                .forClass(CertificateRegistrationRequestDtoV3.class);
        verify(certClientV3).register(eq(connectorInfo), captor.capture());
        assertSame(projected, captor.getValue().getRequestContent());
    }

    @Test
    void registerFailsClosedWhenStructuredContentCannotRideFlatWire() {
        // A connector without CERTIFICATE_REQUEST_STRUCTURED carries only the flat wire; content it cannot
        // represent (here a non-DER extension) must be rejected, not silently dropped.
        when(capabilityService.supports(authority, FeatureFlag.CERTIFICATE_REQUEST_STRUCTURED)).thenReturn(false);
        X509RequestContent content = new X509RequestContent();
        content
                .setExtensions(
                        List.of(new RequestedExtension("1.2.3.4", false, ExtensionValueEncoding.UTF8_STRING, "Zm9v")));
        ClientCertificateRegistrationDto req = new ClientCertificateRegistrationDto();

        assertThrows(ValidationException.class, () -> adapter.register(cert, req, content));
    }

    // ---- issueRegistered: register-bound issue ----

    private CertificateSignRequestDtoV3 issueRegisteredAndCaptureWire(List<MetadataAttribute> replayMeta,
            X509RequestContent content) throws ConnectorException {
        CertificateDataResponseDto body = new CertificateDataResponseDto();
        body.setCertificateData("aXNzdWVkQ2VydA==");
        when(certClientV3.issue(eq(connectorInfo), any())).thenReturn(ResponseEntity.ok(body));

        adapter.issueRegistered(cert, replayMeta, content);

        ArgumentCaptor<CertificateSignRequestDtoV3> captor = ArgumentCaptor.forClass(CertificateSignRequestDtoV3.class);
        verify(certClientV3).issue(eq(connectorInfo), captor.capture());
        return captor.getValue();
    }

    @Test
    void issueRegisteredDereferencesAuthorityAndRaProfileAttributes() throws Exception {
        // issueRegistered is a v3 operation path too: both attribute blobs must be resolved via
        // OperationAttributeResolver, not shipped as bare references to the stateless connector.
        UUID connectorUuid = authority.getConnectorUuid();
        List<RequestAttribute> storedAuthority = List.of(mock(RequestAttribute.class));
        List<RequestAttribute> storedRaProfile = List.of(mock(RequestAttribute.class));
        List<RequestAttribute> resolvedAuthority = List.of(mock(RequestAttribute.class));
        List<RequestAttribute> resolvedRaProfile = List.of(mock(RequestAttribute.class));
        when(attributeEngine
                .getRequestObjectDataAttributesContent(
                        argThat(info -> info != null && info.objectType() == Resource.AUTHORITY)))
                .thenReturn(storedAuthority);
        when(attributeEngine
                .getRequestObjectDataAttributesContent(
                        argThat(info -> info != null && info.objectType() == Resource.RA_PROFILE)))
                .thenReturn(storedRaProfile);
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(connectorUuid, storedAuthority))
                .thenReturn(resolvedAuthority);
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(connectorUuid, storedRaProfile))
                .thenReturn(resolvedRaProfile);

        CertificateSignRequestDtoV3 wire = issueRegisteredAndCaptureWire(List.of(), null);

        assertSame(resolvedAuthority, wire.getAuthorityAttributes(),
                "issueRegistered authorityAttributes must carry the resolved authority-scoped list");
        assertSame(resolvedRaProfile, wire.getRaProfileAttributes(),
                "issueRegistered raProfileAttributes must be resolved, not shipped as bare references");
    }

    @Test
    void issueRegisteredReplaysBindingMetaVerbatim() throws ConnectorException {
        MetadataAttribute handle = mock(MetadataAttribute.class);

        CertificateSignRequestDtoV3 wire = issueRegisteredAndCaptureWire(List.of(handle), null);

        assertEquals(List.of(handle), wire.getMeta());
        // binding meta is authoritative — the stored bag is not consulted
        verify(attributeEngine, never()).getMetadataAttributesDefinitionContent(any());
    }

    @Test
    void issueRegisteredFallsBackToStoredMetaBagWhenBindingHasNoHandle() throws ConnectorException {
        MetadataAttribute stored = mock(MetadataAttribute.class);
        when(attributeEngine.getMetadataAttributesDefinitionContent(any())).thenReturn(List.of(stored));

        CertificateSignRequestDtoV3 wire = issueRegisteredAndCaptureWire(List.of(), null);

        assertEquals(List.of(stored), wire.getMeta());
    }

    @Test
    void issueRegisteredForwardsClientCsrIntact() throws ConnectorException {
        CertificateSignRequestDtoV3 wire = issueRegisteredAndCaptureWire(List.of(), null);

        assertEquals("dGVzdGNzcg==", wire.getRequest());
    }

    @Test
    void issueRegisteredCarriesOverrideIdentityContentWhenSupplied() throws ConnectorException {
        X509RequestContent identity = new X509RequestContent();

        CertificateSignRequestDtoV3 wire = issueRegisteredAndCaptureWire(List.of(), identity);

        assertSame(identity, wire.getRequestContent());
    }

    @Test
    void issueRegisteredOmitsRequestContentWhenOverrideNotClaimed() throws ConnectorException {
        CertificateSignRequestDtoV3 wire = issueRegisteredAndCaptureWire(List.of(), null);

        assertNull(wire.getRequestContent());
    }

    @Test
    void issueRegisteredMaps202ToAsyncAccepted() throws ConnectorException {
        CertificateDataResponseDto body = new CertificateDataResponseDto();
        when(certClientV3.issue(eq(connectorInfo), any())).thenReturn(ResponseEntity.accepted().body(body));

        AdapterOperationResult result = adapter.issueRegistered(cert, List.of(), null);

        assertEquals(AdapterOperationOutcome.ASYNC_ACCEPTED, result.outcome());
    }

    // ---- pollStatus: COMPLETED ----

    @Test
    void pollStatusReturnsCompletedOnHttpCompleted() throws ConnectorException {
        CertificateOperationStatusResponseDto resp = new CertificateOperationStatusResponseDto();
        resp.setStatus(CertificateOperationStatus.COMPLETED);
        resp.setCertificateData("completedCert==");
        when(certClientV3.getIssueStatus(eq(connectorInfo), any(CertificateOperationStatusRequestDtoV3.class)))
                .thenReturn(resp);

        StatusPollResult result = adapter.pollStatus(cert, CertificateOperation.ISSUE);

        assertEquals(CertificateOperationStatus.COMPLETED, result.status());
        assertEquals("completedCert==", result.certificateData());
    }

    // ---- cancel: 204 -> CANCELLED ----

    @Test
    void cancelMapsSuccessToCancelled() throws ConnectorException {
        when(certClientV3.cancelIssue(eq(connectorInfo), any(CertificateOperationCancelRequestDtoV3.class)))
                .thenReturn(ResponseEntity.noContent().build());

        CancelResult result = adapter.cancel(cert, CertificateOperation.ISSUE);

        assertEquals(CancelOutcome.CANCELLED, result.outcome());
    }

    // ---- cancel: 422 OPERATION_PAST_POINT_OF_NO_RETURN -> REFUSED ----

    @Test
    void cancelMaps422PastPonrToRefused() throws ConnectorException {
        ProblemDetailExtended problem = ProblemDetailExtended
                .fromErrorCode(ErrorCode.OPERATION_PAST_POINT_OF_NO_RETURN, "past ponr",
                        URI.create("https://example.com"), null);
        when(certClientV3.cancelIssue(eq(connectorInfo), any())).thenThrow(new ConnectorProblemException(problem));

        CancelResult result = adapter.cancel(cert, CertificateOperation.ISSUE);

        assertEquals(CancelOutcome.REFUSED_PAST_POINT_OF_NO_RETURN, result.outcome());
    }

    // ---- cancel: 422 REGISTRATION_NOT_FOUND -> NOT_TRACKED ----

    @Test
    void cancelMaps422RegistrationNotFoundToNotTracked() throws ConnectorException {
        ProblemDetailExtended problem = ProblemDetailExtended
                .fromErrorCode(ErrorCode.REGISTRATION_NOT_FOUND, "not found", URI.create("https://example.com"), null);
        when(certClientV3.cancelRegister(eq(connectorInfo), any())).thenThrow(new ConnectorProblemException(problem));

        CancelResult result = adapter.cancel(cert, CertificateOperation.REGISTER);

        assertEquals(CancelOutcome.NOT_TRACKED, result.outcome());
    }

    @ParameterizedTest
    @CsvSource({"OPERATION_NOT_TRACKED, 404", "OPERATION_NOT_TRACKED, 422", "REGISTRATION_NOT_FOUND, 422"})
    void returnsNotTracked_whenNotTrackedCodeCarriesASupportedStatus(ErrorCode code, int status)
            throws ConnectorException {
        // given
        var problem = new ConnectorProblemException(problemWithStatus(code, status));
        when(certClientV3.cancelIssue(eq(connectorInfo), any())).thenThrow(problem);

        // when
        CancelResult result = adapter.cancel(cert, CertificateOperation.ISSUE);

        // then
        assertThat(result.outcome()).isEqualTo(CancelOutcome.NOT_TRACKED);
    }

    @ParameterizedTest
    @CsvSource({
            "OPERATION_NOT_TRACKED, 500",
            "OPERATION_NOT_TRACKED, 503",
            "OPERATION_NOT_TRACKED, 400",
            "REGISTRATION_NOT_FOUND, 503",
            "OPERATION_PAST_POINT_OF_NO_RETURN, 500",
            "OPERATION_PAST_POINT_OF_NO_RETURN, 503",
            "OPERATION_PAST_POINT_OF_NO_RETURN, 404"})
    void propagatesProblem_whenCancelStatusIsNotOneTheContractDefinesForTheCode(ErrorCode code, int status)
            throws ConnectorException {
        // given
        var problem = new ConnectorProblemException(problemWithStatus(code, status));
        when(certClientV3.cancelIssue(eq(connectorInfo), any())).thenThrow(problem);

        // when
        ThrowingCallable cancel = () -> adapter.cancel(cert, CertificateOperation.ISSUE);

        // then
        assertThatThrownBy(cancel).isSameAs(problem);
    }

    private static ProblemDetailExtended problemWithStatus(ErrorCode code, int status) {
        ProblemDetailExtended problem = ProblemDetailExtended
                .fromErrorCode(code, "connector answer", URI.create("https://example.com"), null);
        problem.setStatus(status);
        return problem;
    }

    @Test
    void throwsNotSentWithoutCallingTheConnector_whenASecretOfTheCancelRequestIsNotFound() throws ConnectorException {
        // given
        var secretNotFound = new ConnectorEntityNotFoundException("Secret content not found");
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(eq(authority.getConnectorUuid()), any()))
                .thenThrow(secretNotFound);

        // when
        ThrowingCallable cancel = () -> adapter.cancel(cert, CertificateOperation.ISSUE);

        // then
        assertThatThrownBy(cancel)
                .isInstanceOfSatisfying(CancelNotSentException.class,
                        e -> assertThat(e.reason()).isSameAs(secretNotFound));
        verifyNoInteractions(certClientV3);
    }

    @Test
    void throwsNotSentWithoutCallingTheConnector_whenAReferenceOfTheCancelRequestIsInvalid() throws ConnectorException {
        // given
        var disabledSecret = new ValidationException("Secret is disabled");
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(eq(authority.getConnectorUuid()), any()))
                .thenThrow(disabledSecret);

        // when
        ThrowingCallable cancel = () -> adapter.cancel(cert, CertificateOperation.ISSUE);

        // then
        assertThatThrownBy(cancel)
                .isInstanceOfSatisfying(CancelNotSentException.class,
                        e -> assertThat(e.reason()).isSameAs(disabledSecret));
        verifyNoInteractions(certClientV3);
    }

    @Test
    void throwsNotSentWithoutCallingTheConnector_whenTheConnectorIsNotFound() throws Exception {
        // given
        when(connectorService.getConnectorForApiClient(authority.getConnectorUuid()))
                .thenThrow(new NotFoundException("connector missing"));

        // when
        ThrowingCallable cancel = () -> adapter.cancel(cert, CertificateOperation.ISSUE);

        // then
        assertThatThrownBy(cancel)
                .isInstanceOfSatisfying(CancelNotSentException.class,
                        e -> assertThat(e.reason()).isInstanceOf(ConnectorException.class));
        verifyNoInteractions(certClientV3);
    }

    @Test
    void throwsConnectionServiceException_whenCancelAnswersRedirect() throws ConnectorException {
        // given
        ResponseEntity<Void> redirect = ResponseEntity.status(HttpStatus.FOUND).build();
        when(certClientV3.cancelIssue(eq(connectorInfo), any())).thenReturn(redirect);

        // when
        ThrowingCallable cancel = () -> adapter.cancel(cert, CertificateOperation.ISSUE);

        // then
        assertThatThrownBy(cancel)
                .isInstanceOfSatisfying(ConnectionServiceException.class,
                        e -> assertThat(e.getHttpStatus()).isEqualTo(HttpStatus.FOUND));
    }

    // ---- connector not found -> ConnectorException ----

    @Test
    void connectorNotFound_wrappedAsConnectorException() throws NotFoundException {
        UUID connectorUuid = authority.getConnectorUuid();
        when(connectorService.getConnectorForApiClient(connectorUuid))
                .thenThrow(new NotFoundException("Connector not found"));

        assertThrows(ConnectorException.class, () -> adapter.listIssueAttributes(authority, null));
    }

    // ---- renew ----

    @Test
    void renewMaps200ToSyncOk() throws ConnectorException {
        CertificateDataResponseDto body = new CertificateDataResponseDto();
        body.setCertificateData("renewed==");
        when(certClientV3.renew(eq(connectorInfo), any())).thenReturn(ResponseEntity.ok(body));

        AdapterOperationResult result = adapter.renew(oldCert, cert, new ClientCertificateRenewRequestDto());

        assertEquals(AdapterOperationOutcome.SYNC_OK, result.outcome());
        assertEquals("renewed==", result.certificateData());
    }

    @Test
    void renewMaps202ToAsyncAccepted() throws ConnectorException {
        when(certClientV3.renew(eq(connectorInfo), any())).thenReturn(ResponseEntity.status(202).build());

        AdapterOperationResult result = adapter.renew(oldCert, cert, new ClientCertificateRenewRequestDto());

        assertEquals(AdapterOperationOutcome.ASYNC_ACCEPTED, result.outcome());
    }

    @Test
    void renewPutsPersistedRenewAttributesOnTheWire() throws ConnectorException {
        List<RequestAttribute> renewValues = List.of(new RequestAttributeV3());
        when(attributeEngine
                .getRequestObjectDataAttributesContent(
                        argThat(info -> info != null && AttributeOperation.CERTIFICATE_RENEW.equals(info.operation()))))
                .thenReturn(renewValues);
        when(certClientV3.renew(eq(connectorInfo), any()))
                .thenReturn(ResponseEntity.ok(new CertificateDataResponseDto()));

        // null request DTO = the rekey path; the wire attributes must come from the engine either way.
        adapter.renew(oldCert, cert, null);

        ArgumentCaptor<CertificateRenewRequestDtoV3> wire = ArgumentCaptor.forClass(CertificateRenewRequestDtoV3.class);
        verify(certClientV3).renew(eq(connectorInfo), wire.capture());
        assertEquals(renewValues, wire.getValue().getAttributes());
    }

    @Test
    void renewCarriesSeededContentWhenConnectorAdvertisesStructured() throws Exception {
        givenPredecessorWithDnsSan();
        when(capabilityService.supports(authority, FeatureFlag.CERTIFICATE_REQUEST_STRUCTURED)).thenReturn(true);

        CertificateRenewRequestDtoV3 wire = renewAndCaptureWire(new ClientCertificateRenewRequestDto());

        X509RequestContent content = assertInstanceOf(X509RequestContent.class, wire.getRequestContent());
        assertEquals("old.example.com", content.getSubject().get(0).getValue());
        assertEquals(GeneralNameType.DNS, content.getSubjectAltNames().get(0).getType());
        assertEquals("old.example.com", content.getSubjectAltNames().get(0).getValue());
        // the CSR still travels beside the content, authoritative for key and proof of possession
        assertEquals("dGVzdGNzcg==", wire.getRequest());
    }

    @Test
    void renewLeavesContentUnsetWhenConnectorDoesNotAdvertiseStructured() throws Exception {
        givenPredecessorWithDnsSan();
        when(capabilityService.supports(authority, FeatureFlag.CERTIFICATE_REQUEST_STRUCTURED)).thenReturn(false);

        CertificateRenewRequestDtoV3 wire = renewAndCaptureWire(new ClientCertificateRenewRequestDto());

        assertNull(wire.getRequestContent());
    }

    @Test
    void renewSeedsFromSuppliedCsrRatherThanThePredecessor() throws Exception {
        givenPredecessorWithDnsSan();
        when(capabilityService.supports(authority, FeatureFlag.CERTIFICATE_REQUEST_STRUCTURED)).thenReturn(true);
        String supplied = suppliedCsr("CN=new.example.com");
        cert.getCertificateRequest().setContent(supplied);
        cert.getCertificateRequest().setCertificateRequestFormat(CertificateRequestFormat.PKCS10);
        ClientCertificateRenewRequestDto req = new ClientCertificateRenewRequestDto();
        req.setRequest(supplied);

        CertificateRenewRequestDtoV3 wire = renewAndCaptureWire(req);

        X509RequestContent content = assertInstanceOf(X509RequestContent.class, wire.getRequestContent());
        assertEquals("new.example.com", content.getSubject().get(0).getValue());
    }

    @Test
    void rekeySeedsFromThePredecessorEvenWithNoRequestDto() throws Exception {
        givenPredecessorWithDnsSan();
        when(capabilityService.supports(authority, FeatureFlag.CERTIFICATE_REQUEST_STRUCTURED)).thenReturn(true);

        // null request DTO = the rekey path, which reaches the connector through renew
        CertificateRenewRequestDtoV3 wire = renewAndCaptureWire(null);

        X509RequestContent content = assertInstanceOf(X509RequestContent.class, wire.getRequestContent());
        assertEquals("old.example.com", content.getSubject().get(0).getValue());
    }

    private void givenPredecessorWithDnsSan() throws Exception {
        oldCert
                .getCertificateContent()
                .setContent(Base64
                        .getEncoder()
                        .encodeToString(CertificateTestUtil
                                .createCertificateWithSubjectAndSans("CN=old.example.com",
                                        new GeneralName(GeneralName.dNSName, "old.example.com"))
                                .getEncoded()));
    }

    private String suppliedCsr(String subjectDn) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        PKCS10CertificationRequestBuilder builder = new JcaPKCS10CertificationRequestBuilder(new X500Name(subjectDn),
                kp.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate());
        return Base64.getEncoder().encodeToString(builder.build(signer).getEncoded());
    }

    private CertificateRenewRequestDtoV3 renewAndCaptureWire(ClientCertificateRenewRequestDto req)
            throws ConnectorException {
        when(certClientV3.renew(eq(connectorInfo), any()))
                .thenReturn(ResponseEntity.ok(new CertificateDataResponseDto()));
        adapter.renew(oldCert, cert, req);
        ArgumentCaptor<CertificateRenewRequestDtoV3> captor = ArgumentCaptor
                .forClass(CertificateRenewRequestDtoV3.class);
        verify(certClientV3).renew(eq(connectorInfo), captor.capture());
        return captor.getValue();
    }

    // ---- attribute listing / validation / connection check ----

    @Test
    void listAuthorityInstanceAttributesDelegates() throws ConnectorException {
        List<BaseAttribute> expected = List.of(mock(BaseAttribute.class));
        when(authorityClientV3.listAuthorityAttributes(connectorInfo)).thenReturn(expected);
        assertEquals(expected, adapter.listAuthorityInstanceAttributes(authority));
    }

    @Test
    void listRaProfileAttributesDelegates() throws ConnectorException {
        List<BaseAttribute> expected = List.of(mock(BaseAttribute.class));
        when(authorityClientV3.listRaProfileAttributes(eq(connectorInfo), any())).thenReturn(expected);
        assertEquals(expected, adapter.listRaProfileAttributes(authority));
    }

    @Test
    void listIssueAttributesDelegates() throws ConnectorException {
        List<BaseAttribute> expected = List.of(mock(BaseAttribute.class));
        when(certClientV3.listIssueAttributes(eq(connectorInfo), any())).thenReturn(expected);
        assertEquals(expected, adapter.listIssueAttributes(authority, raProfile));
    }

    @Test
    void listRevokeAttributesDelegates() throws ConnectorException {
        List<BaseAttribute> expected = List.of(mock(BaseAttribute.class));
        when(certClientV3.listRevokeAttributes(eq(connectorInfo), any())).thenReturn(expected);
        assertEquals(expected, adapter.listRevokeAttributes(authority, raProfile));
    }

    @Test
    void listRegisterAttributesDelegates() throws ConnectorException {
        List<BaseAttribute> expected = List.of(mock(BaseAttribute.class));
        when(certClientV3.listRegisterAttributes(eq(connectorInfo), any())).thenReturn(expected);
        assertEquals(expected, adapter.listRegisterAttributes(authority, raProfile));
    }

    // ---- request / renew / identify attribute schemas: optional endpoints, defensive resolution ----

    @Test
    void listCertificateRequestAttributesDelegates() throws ConnectorException {
        List<BaseAttribute> expected = List.of(mock(BaseAttribute.class));
        when(certClientV3.listRequestAttributes(eq(connectorInfo), any())).thenReturn(expected);
        assertEquals(expected, adapter.listCertificateRequestAttributes(authority, raProfile));
    }

    @Test
    void listRenewAttributesDelegates() throws ConnectorException {
        List<BaseAttribute> expected = List.of(mock(BaseAttribute.class));
        when(certClientV3.listRenewAttributes(eq(connectorInfo), any())).thenReturn(expected);
        assertEquals(expected, adapter.listRenewAttributes(authority, raProfile));
    }

    @Test
    void nullRequestSchemaBodyResolvesEmpty() throws ConnectorException {
        when(certClientV3.listRequestAttributes(eq(connectorInfo), any())).thenReturn(null);
        assertEquals(List.of(), adapter.listCertificateRequestAttributes(authority, raProfile));
    }

    @Test
    void nullRenewSchemaBodyResolvesEmpty() throws ConnectorException {
        when(certClientV3.listRenewAttributes(eq(connectorInfo), any())).thenReturn(null);
        assertEquals(List.of(), adapter.listRenewAttributes(authority, raProfile));
    }

    @Test
    void nullIdentifySchemaBodyResolvesEmpty() throws ConnectorException {
        when(certClientV3.listIdentifyAttributes(eq(connectorInfo), any())).thenReturn(null);
        assertEquals(List.of(), adapter.listIdentifyAttributes(authority, raProfile));
    }

    @Test
    void listIdentifyAttributesDelegates() throws ConnectorException {
        List<BaseAttribute> expected = List.of(mock(BaseAttribute.class));
        when(certClientV3.listIdentifyAttributes(eq(connectorInfo), any())).thenReturn(expected);
        assertEquals(expected, adapter.listIdentifyAttributes(authority, raProfile));
    }

    @Test
    void notServedEndpointResolvesEmpty_404() throws ConnectorException {
        when(certClientV3.listRenewAttributes(eq(connectorInfo), any()))
                .thenThrow(new ConnectorEntityNotFoundException("no such route"));
        assertEquals(List.of(), adapter.listRenewAttributes(authority, raProfile));
    }

    @Test
    void operationNotSupportedProblemResolvesEmpty_501() throws ConnectorException {
        ProblemDetailExtended problem = ProblemDetailExtended
                .fromErrorCode(ErrorCode.OPERATION_NOT_SUPPORTED, "no renew schema", null, null);
        when(certClientV3.listRenewAttributes(eq(connectorInfo), any()))
                .thenThrow(new ConnectorProblemException(problem));
        assertEquals(List.of(), adapter.listRenewAttributes(authority, raProfile));
    }

    @Test
    void bare501WithoutProblemBodyResolvesEmpty() throws ConnectorException {
        when(certClientV3.listIdentifyAttributes(eq(connectorInfo), any()))
                .thenThrow(new ConnectorServerException("Not Implemented", HttpStatus.NOT_IMPLEMENTED));
        assertEquals(List.of(), adapter.listIdentifyAttributes(authority, raProfile));
    }

    @Test
    void resourceNotFoundProblemResolvesEmpty_404() throws ConnectorException {
        // ms-adcs-ng and DLM answer unmatched routes with a RESOURCE_NOT_FOUND problem document, not a bare 404.
        ProblemDetailExtended problem = ProblemDetailExtended
                .fromErrorCode(ErrorCode.RESOURCE_NOT_FOUND, "No endpoint matched the request path.", null, null);
        when(certClientV3.listRenewAttributes(eq(connectorInfo), any()))
                .thenThrow(new ConnectorProblemException(problem));
        assertEquals(List.of(), adapter.listRenewAttributes(authority, raProfile));
    }

    @Test
    void notFoundProblemWithoutErrorCodeResolvesEmpty() throws ConnectorException {
        ProblemDetailExtended problem = new ProblemDetailExtended();
        problem.setStatus(HttpStatus.NOT_FOUND.value());
        problem.setTitle("Not Found");
        when(certClientV3.listRequestAttributes(eq(connectorInfo), any()))
                .thenThrow(new ConnectorProblemException(problem));
        assertEquals(List.of(), adapter.listCertificateRequestAttributes(authority, raProfile));
    }

    @Test
    void notFoundProblemWithSpecificErrorCodeStillPropagates() throws ConnectorException {
        ProblemDetailExtended problem = ProblemDetailExtended
                .fromErrorCode(ErrorCode.ATTRIBUTE_DEFINITION_NOT_FOUND, "stale definition", null, null);
        when(certClientV3.listIdentifyAttributes(eq(connectorInfo), any()))
                .thenThrow(new ConnectorProblemException(problem));
        assertThrows(ConnectorProblemException.class, () -> adapter.listIdentifyAttributes(authority, raProfile));
    }

    @Test
    void otherProblemCodesStillPropagate() throws ConnectorException {
        ProblemDetailExtended problem = ProblemDetailExtended
                .fromErrorCode(ErrorCode.CREDENTIAL_INVALID, "bad credentials", null, null);
        when(certClientV3.listRenewAttributes(eq(connectorInfo), any()))
                .thenThrow(new ConnectorProblemException(problem));
        assertThrows(ConnectorProblemException.class, () -> adapter.listRenewAttributes(authority, raProfile));
    }

    @Test
    void other5xxStillPropagates() throws ConnectorException {
        when(certClientV3.listRenewAttributes(eq(connectorInfo), any()))
                .thenThrow(new ConnectorServerException("boom", HttpStatus.INTERNAL_SERVER_ERROR));
        assertThrows(ConnectorServerException.class, () -> adapter.listRenewAttributes(authority, raProfile));
    }

    @Test
    void communicationFailureStillPropagates() throws ConnectorException {
        when(certClientV3.listRenewAttributes(eq(connectorInfo), any()))
                .thenThrow(new ConnectorCommunicationException("timeout", connectorInfo));
        assertThrows(ConnectorCommunicationException.class, () -> adapter.listRenewAttributes(authority, raProfile));
    }

    @Test
    void listRenewAttributesFailsClosedWhenConnectorEchoesResolvedSecret() throws Exception {
        UUID connectorUuid = authority.getConnectorUuid();
        ResourceObjectContent secretContent = new ResourceObjectContent();
        secretContent.setData(new ResourceSecretContentData("u", "n", new ApiKeySecretContent("s3cr3t-token")));
        RequestAttribute resolvedSecret = new RequestAttributeV3(UUID.randomUUID(), "oauthClient",
                AttributeContentType.RESOURCE, List.<BaseAttributeContentV3<?>>of(secretContent));
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(eq(connectorUuid), any()))
                .thenReturn(List.of(resolvedSecret));

        DataAttributeV3 echoed = new DataAttributeV3();
        echoed.setName("validityOverride");
        echoed.setContent(List.of(new StringAttributeContentV3("s3cr3t-token")));
        when(certClientV3.listRenewAttributes(eq(connectorInfo), any(CertificateAttributeListRequestDtoV3.class)))
                .thenReturn(List.<BaseAttribute>of(echoed));

        assertThrows(OutboundSecretLeakException.class, () -> adapter.listRenewAttributes(authority, raProfile),
                "a connector echoing a resolved secret into the renew schema must fail closed");
    }

    @Test
    void validateAttributesAreNoOpForV3() {
        // v3 dropped the connector-side /validate; these must neither call the connector nor throw.
        adapter.validateIssueAttributes(authority, List.of());
        adapter.validateRevokeAttributes(authority, List.of());
        verifyNoInteractions(certClientV3);
    }

    @Test
    void validateRaProfileAttributesReturnsTrueWithoutConnectorCall() throws ConnectorException {
        // v3 has no connector-side RA-profile /validate; the adapter must report success (never
        // Boolean.FALSE, which callers treat as rejection) without any connector round-trip —
        // structural validation happens caller-side against the listed definitions.
        adapter.validateRaProfileAttributes(authority, List.of(mock(RequestAttribute.class)));
        verifyNoInteractions(authorityClientV3, certClientV3);
    }

    // ── CheckAuthorityConnection ──────────────────────────────────────────────

    @Nested
    class CheckAuthorityConnection {

        @Test
        void returnsTheReportedMetadata_whenTheConnectorAnswersWithMetadata() throws Exception {
            // given
            var accountUrl = new MetadataAttributeV3();
            accountUrl.setName("acmeAccountUrl");
            var body = new AuthorityConnectionResponseDto();
            body.setMetadata(List.of(accountUrl));
            when(authorityClientV3.checkAuthorityConnection(connectorInfo, List.of()))
                    .thenReturn(ResponseEntity.ok(body));

            // when
            List<MetadataAttribute> metadata = adapter.checkAuthorityConnection(authority, List.of());

            // then
            assertThat(metadata).containsExactly(accountUrl);
        }

        @Test
        void returnsNoMetadata_whenTheConnectorAnswersWithoutContent() throws Exception {
            // given
            when(authorityClientV3.checkAuthorityConnection(connectorInfo, List.of()))
                    .thenReturn(ResponseEntity.noContent().build());

            // when
            List<MetadataAttribute> metadata = adapter.checkAuthorityConnection(authority, List.of());

            // then
            assertThat(metadata).isEmpty();
        }

        @Test
        void returnsNoMetadata_whenTheBodyCarriesNoMetadata() throws Exception {
            // given
            var bodyWithoutMetadata = new AuthorityConnectionResponseDto();
            when(authorityClientV3.checkAuthorityConnection(connectorInfo, List.of()))
                    .thenReturn(ResponseEntity.ok(bodyWithoutMetadata));

            // when
            List<MetadataAttribute> metadata = adapter.checkAuthorityConnection(authority, List.of());

            // then
            assertThat(metadata).isEmpty();
        }
    }

    // ---- pollStatus: revoke + register branches ----

    @Test
    void pollStatusUsesRevokeEndpointForRevoke() throws ConnectorException {
        CertificateOperationStatusResponseDto resp = new CertificateOperationStatusResponseDto();
        resp.setStatus(CertificateOperationStatus.IN_PROGRESS);
        when(certClientV3.getRevokeStatus(eq(connectorInfo), any())).thenReturn(resp);

        StatusPollResult result = adapter.pollStatus(cert, CertificateOperation.REVOKE);

        assertEquals(CertificateOperationStatus.IN_PROGRESS, result.status());
        verify(certClientV3).getRevokeStatus(eq(connectorInfo), any());
    }

    @Test
    void pollStatusUsesRegisterEndpointForRegister() throws ConnectorException {
        CertificateOperationStatusResponseDto resp = new CertificateOperationStatusResponseDto();
        resp.setStatus(CertificateOperationStatus.FAILED);
        resp.setReason("rejected upstream");
        when(certClientV3.getRegisterStatus(eq(connectorInfo), any())).thenReturn(resp);

        StatusPollResult result = adapter.pollStatus(cert, CertificateOperation.REGISTER);

        assertEquals(CertificateOperationStatus.FAILED, result.status());
        assertEquals("rejected upstream", result.reason());
    }

    @Test
    void flagsTheReasonForOperatorsOnly_whenItQuotesASecretThePollSent() throws Exception {
        // given
        var sentSecret = "s3cr3t-token";
        var reasonQuotingSecret = "upstream login with " + sentSecret + " refused";
        resolveAttributesToSecret(sentSecret);
        answerIssueStatusFailed(reasonQuotingSecret);

        // when
        StatusPollResult result = adapter.pollStatus(cert, CertificateOperation.ISSUE);

        // then
        assertThat(result.reason()).isEqualTo(reasonQuotingSecret);
        assertThat(result.requesterReason()).isNull();
    }

    @ParameterizedTest
    @EnumSource(value = Resource.class, names = {"AUTHORITY", "RA_PROFILE", "CERTIFICATE"})
    void flagsTheReasonForOperatorsOnly_whenItQuotesAnEncryptedValueTheConnectorReceived(Resource scope)
            throws Exception {
        // given
        var encryptedValue = "upstream-api-password";
        var reasonQuotingValue = "login with " + encryptedValue + " refused";
        ObjectAttributeContent encryptedRow = sealedRow("apiPassword", encryptedValue);
        lenient().when(attributeEngine.getStoredObjectDataAttributesContent(any())).thenReturn(List.of());
        doReturn(List.of(encryptedRow))
                .when(attributeEngine)
                .getStoredObjectDataAttributesContent(argThat(info -> info != null && info.objectType() == scope));
        RequestAttribute resolvedPlain = new RequestAttributeV3(encryptedRow.uuid(), encryptedRow.name(),
                AttributeContentType.STRING,
                List.<BaseAttributeContentV3<?>>of(new StringAttributeContentV3(encryptedValue)));
        lenient()
                .when(operationAttributeResolver
                        .resolveForConnectorRequestAsSystem(eq(authority.getConnectorUuid()), any()))
                .thenReturn(List.of(resolvedPlain));
        answerIssueStatusFailed(reasonQuotingValue);

        // when
        StatusPollResult result = adapter.pollStatus(cert, CertificateOperation.ISSUE);

        // then
        assertThat(result.requesterReason()).isNull();
    }

    @Test
    void flagsTheReasonForOperatorsOnly_whenItQuotesAnEncryptedNumberThePollSent() throws Exception {
        // given
        var encryptedPin = 48151623;
        var reasonQuotingPin = "token login with PIN " + encryptedPin + " refused";
        ObjectAttributeContent encryptedRow = sealedRow("tokenPin", String.valueOf(encryptedPin));
        lenient().when(attributeEngine.getStoredObjectDataAttributesContent(any())).thenReturn(List.of());
        doReturn(List.of(encryptedRow))
                .when(attributeEngine)
                .getStoredObjectDataAttributesContent(
                        argThat(info -> info != null && info.objectType() == Resource.AUTHORITY));
        RequestAttribute resolvedPin = new RequestAttributeV3(encryptedRow.uuid(), encryptedRow.name(),
                AttributeContentType.INTEGER,
                List.<BaseAttributeContentV3<?>>of(new IntegerAttributeContentV3(encryptedPin)));
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(eq(authority.getConnectorUuid()), any()))
                .thenReturn(List.of(resolvedPin));
        answerIssueStatusFailed(reasonQuotingPin);

        // when
        StatusPollResult result = adapter.pollStatus(cert, CertificateOperation.ISSUE);

        // then
        assertThat(result.requesterReason()).isNull();
    }

    @Test
    void returnsTheStatusWithTheReasonKeptFromTheRequester_whenTheSentSecretsCannotBeRead() throws Exception {
        // given
        var authorityReason = "domain is on the deny list";
        lenient().when(attributeEngine.getStoredObjectDataAttributesContent(any())).thenReturn(List.of());
        doThrow(new IllegalStateException("database unavailable"))
                .when(attributeEngine)
                .getStoredObjectDataAttributesContent(
                        argThat(info -> info != null && info.objectType() == Resource.CERTIFICATE));
        answerIssueStatusFailed(authorityReason);

        // when
        StatusPollResult result = adapter.pollStatus(cert, CertificateOperation.ISSUE);

        // then
        assertThat(result.status()).isEqualTo(CertificateOperationStatus.FAILED);
        assertThat(result.reason()).isEqualTo(authorityReason);
        assertThat(result.requesterReason()).isNull();
    }

    @Test
    void keepsTheReasonForTheRequester_whenItQuotesNoSecretThePollSent() throws Exception {
        // given
        var authorityReason = "domain is on the deny list";
        resolveAttributesToSecret("s3cr3t-token");
        answerIssueStatusFailed(authorityReason);

        // when
        StatusPollResult result = adapter.pollStatus(cert, CertificateOperation.ISSUE);

        // then
        assertThat(result.requesterReason()).isEqualTo(authorityReason);
    }

    @Test
    void pollStatusWrapsReferenceValidationAsConnectorException() throws ConnectorException {
        // CertificateStatusPollListener recovers only from ConnectorException, and that catch is the sole path by
        // which a failing poll fails the certificate out. An unwrapped ValidationException escapes it and leaves the
        // poll row for the sweeper to re-enqueue forever.
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(eq(authority.getConnectorUuid()), any()))
                .thenThrow(new ValidationException("Secret test-secret is not enabled"));

        ConnectorException thrown = assertThrows(ConnectorException.class,
                () -> adapter.pollStatus(cert, CertificateOperation.ISSUE));

        assertInstanceOf(ValidationException.class, thrown.getCause());
    }

    // ---- cancel: revoke branch ----

    @Test
    void cancelUsesCancelRevokeForRevoke() throws ConnectorException {
        when(certClientV3.cancelRevoke(eq(connectorInfo), any())).thenReturn(ResponseEntity.noContent().build());

        CancelResult result = adapter.cancel(cert, CertificateOperation.REVOKE);

        assertEquals(CancelOutcome.CANCELLED, result.outcome());
        verify(certClientV3).cancelRevoke(eq(connectorInfo), any());
    }

    // ── ListCertificateTypes ──────────────────────────────────────────────────

    @Nested
    class ListCertificateTypes {

        @Test
        void returnsTheTypesTheConnectorLists_whenItOffersTheOperation() throws Exception {
            // given
            var listed = List
                    .of(SupportedCertificateTypeDtoV3.of(CertificateType.X509),
                            SupportedCertificateTypeDtoV3.of(CertificateType.SSH));
            when(authorityClientV3.listCertificateTypes(eq(connectorInfo), any())).thenReturn(listed);

            // when
            Set<CertificateType> types = adapter.listCertificateTypes(authority, raProfile);

            // then
            assertThat(types).containsExactlyInAnyOrder(CertificateType.X509, CertificateType.SSH);
        }

        @Test
        void returnsX509Only_whenTheConnectorListsNoTypes() throws Exception {
            // given
            when(authorityClientV3.listCertificateTypes(eq(connectorInfo), any())).thenReturn(List.of());

            // when
            Set<CertificateType> types = adapter.listCertificateTypes(authority, raProfile);

            // then
            assertThat(types).containsExactly(CertificateType.X509);
        }

        @Test
        void sendsTheAttributesOfTheAuthorityAndTheRaProfile_whenListingTheTypes() throws Exception {
            // given
            var authorityAttribute = aCustomAttribute().withName("caUrl").build();
            var raProfileAttribute = aCustomAttribute().withName("template").build();
            when(attributeEngine
                    .getRequestObjectDataAttributesContent(
                            argThat(info -> info != null && info.objectType() == Resource.AUTHORITY)))
                    .thenReturn(List.of(authorityAttribute));
            when(attributeEngine
                    .getRequestObjectDataAttributesContent(
                            argThat(info -> info != null && info.objectType() == Resource.RA_PROFILE)))
                    .thenReturn(List.of(raProfileAttribute));
            when(operationAttributeResolver.resolveForConnectorRequestAsSystem(eq(authority.getConnectorUuid()), any()))
                    .thenAnswer(invocation -> invocation.getArgument(1));
            when(authorityClientV3.listCertificateTypes(eq(connectorInfo), any())).thenReturn(List.of());
            var sent = ArgumentCaptor.forClass(CertificateTypesRequestDtoV3.class);

            // when
            adapter.listCertificateTypes(authority, raProfile);

            // then
            verify(authorityClientV3).listCertificateTypes(eq(connectorInfo), sent.capture());
            assertThat(sent.getValue().getAuthorityAttributes()).containsExactly(authorityAttribute);
            assertThat(sent.getValue().getRaProfileAttributes()).containsExactly(raProfileAttribute);
        }

        @ParameterizedTest
        @MethodSource("notOfferedAnswers")
        void returnsX509Only_whenTheConnectorDoesNotOfferTheOperation(ConnectorException notOffered) throws Exception {
            // given
            when(authorityClientV3.listCertificateTypes(eq(connectorInfo), any())).thenThrow(notOffered);

            // when
            Set<CertificateType> types = adapter.listCertificateTypes(authority, raProfile);

            // then
            assertThat(types).containsExactly(CertificateType.X509);
        }

        @Test
        void throwsAConnectorFailure_whenTheConnectorRefusesTheRequestAsInvalid() throws Exception {
            // given
            var connectorRefusal = new ValidationException("text written by the connector");
            when(authorityClientV3.listCertificateTypes(eq(connectorInfo), any())).thenThrow(connectorRefusal);

            // when
            ThrowingCallable list = () -> adapter.listCertificateTypes(authority, raProfile);

            // then
            assertThatThrownBy(list)
                    .isInstanceOfSatisfying(ConnectorException.class,
                            failure -> assertThat(failure.getCause()).isSameAs(connectorRefusal));
        }

        @Test
        void returnsX509Only_whenTheConnectorAnswersWithoutABody() throws Exception {
            // given
            when(authorityClientV3.listCertificateTypes(eq(connectorInfo), any())).thenReturn(null);

            // when
            Set<CertificateType> types = adapter.listCertificateTypes(authority, raProfile);

            // then
            assertThat(types).containsExactly(CertificateType.X509);
        }

        @Test
        void propagatesTheFailure_whenTheConnectorFailsForAnotherReason() throws Exception {
            // given
            var serverError = new ConnectorServerException("boom", HttpStatus.INTERNAL_SERVER_ERROR);
            when(authorityClientV3.listCertificateTypes(eq(connectorInfo), any())).thenThrow(serverError);

            // when
            ThrowingCallable listTypes = () -> adapter.listCertificateTypes(authority, raProfile);

            // then
            assertThatThrownBy(listTypes).isSameAs(serverError);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static Stream<Arguments> notOfferedAnswers() {
            var notFoundWithoutCode = new ProblemDetailExtended();
            notFoundWithoutCode.setStatus(HttpStatus.NOT_FOUND.value());
            var notImplementedWithoutCode = new ProblemDetailExtended();
            notImplementedWithoutCode.setStatus(HttpStatus.NOT_IMPLEMENTED.value());
            return Stream
                    .of(arguments(named("bare 404", new ConnectorEntityNotFoundException("no such route"))),
                            arguments(named("bare 501",
                                    new ConnectorServerException("Not Implemented", HttpStatus.NOT_IMPLEMENTED))),
                            arguments(named("operation not supported",
                                    new ConnectorProblemException(ProblemDetailExtended
                                            .fromErrorCode(ErrorCode.OPERATION_NOT_SUPPORTED, "no types", null,
                                                    null)))),
                            arguments(named("resource not found problem",
                                    new ConnectorProblemException(ProblemDetailExtended
                                            .fromErrorCode(ErrorCode.RESOURCE_NOT_FOUND, "no route", null, null)))),
                            arguments(named("404 problem without a code",
                                    new ConnectorProblemException(notFoundWithoutCode))),
                            arguments(named("501 problem without a code",
                                    new ConnectorProblemException(notImplementedWithoutCode))));
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void resolveAttributesToSecret(String secret) throws ConnectorException {
        ResourceObjectContent secretContent = new ResourceObjectContent();
        secretContent.setData(new ResourceSecretContentData("u", "n", new ApiKeySecretContent(secret)));
        RequestAttribute resolvedSecret = new RequestAttributeV3(UUID.randomUUID(), "oauthClient",
                AttributeContentType.RESOURCE, List.<BaseAttributeContentV3<?>>of(secretContent));
        when(operationAttributeResolver.resolveForConnectorRequestAsSystem(eq(authority.getConnectorUuid()), any()))
                .thenReturn(List.of(resolvedSecret));
    }

    private void answerIssueStatusFailed(String reason) throws ConnectorException {
        CertificateOperationStatusResponseDto resp = new CertificateOperationStatusResponseDto();
        resp.setStatus(CertificateOperationStatus.FAILED);
        resp.setReason(reason);
        when(certClientV3.getIssueStatus(eq(connectorInfo), any(CertificateOperationStatusRequestDtoV3.class)))
                .thenReturn(resp);
    }

    /** A row as the attribute engine stores a protected value, sealed under the test application's key. */
    private static ObjectAttributeContent sealedRow(String name, String value) {
        Security.addProvider(new BouncyCastleProvider());
        new SecretsUtil().setEncryptionKeyStatic(TEST_APPLICATION_ENCRYPTION_KEY);
        String sealed = SecretsUtil.encryptAndEncodeSecretString(value, SecretEncodingVersion.V1);
        return new ObjectAttributeContent(UUID.randomUUID(), name, name, AttributeType.DATA,
                AttributeContentType.STRING, new StringAttributeContentV3(), 3, sealed);
    }

    private static Stream<Arguments> encryptedIdentifyValues() {
        return Stream
                .of(Arguments
                        .of(named("text", AttributeContentType.STRING),
                                new StringAttributeContentV3("agent-passphrase-42"), "agent-passphrase-42"),
                        Arguments
                                .of(named("number", AttributeContentType.INTEGER), new IntegerAttributeContentV3(4242),
                                        "4242"),
                        Arguments
                                .of(named("text nested in an object", AttributeContentType.OBJECT),
                                        new ObjectAttributeContentV3(
                                                new HashMap<>(Map.of("passphrase", "nested-passphrase-7"))),
                                        "nested-passphrase-7"),
                        Arguments
                                .of(named("number nested in an object", AttributeContentType.OBJECT),
                                        new ObjectAttributeContentV3(new HashMap<>(Map.of("pin", 731942))), "731942"));
    }

    private static ConnectorProblemException identifyRefusal(String detail) {
        var problem = ProblemDetailExtended.fromErrorCode(ErrorCode.RESOURCE_NOT_FOUND, detail, null, null);
        return new ConnectorProblemException(problem);
    }

    // ── CvcaKeyRollover ───────────────────────────────────────────────────────
    @Nested
    class CvcaKeyRollover {

        @Test
        void sendsTheCvcaAndTheNextHolderReference_whenARolloverIsPrepared() throws ConnectorException {
            // given
            CvcaRolloverPrepareResponseDto prepared = new CvcaRolloverPrepareResponseDto();
            when(authorityClientV3.prepareCvcaRollover(eq(connectorInfo), any(CvcaRolloverPrepareRequestDtoV3.class)))
                    .thenReturn(prepared);

            // when
            CvcaRolloverPrepareResponseDto response = adapter
                    .prepareCvcaRollover(authority, raProfile, "Y3ZjYQ==", "SEILMCVCA00002");

            // then
            assertThat(response).isSameAs(prepared);
            ArgumentCaptor<CvcaRolloverPrepareRequestDtoV3> sent = ArgumentCaptor
                    .forClass(CvcaRolloverPrepareRequestDtoV3.class);
            verify(authorityClientV3).prepareCvcaRollover(eq(connectorInfo), sent.capture());
            assertThat(sent.getValue().getCvcaCertificate()).isEqualTo("Y3ZjYQ==");
            assertThat(sent.getValue().getNextHolderReference()).isEqualTo("SEILMCVCA00002");
        }

        @Test
        void sendsTheCvcaAndTheMetadata_whenARolloverIsActivated() throws ConnectorException {
            // given
            List<MetadataAttribute> meta = List.of(mock(MetadataAttribute.class));

            // when
            adapter.activateCvcaRollover(authority, raProfile, "Y3ZjYQ==", meta);

            // then
            ArgumentCaptor<CvcaRolloverRequestDtoV3> sent = ArgumentCaptor.forClass(CvcaRolloverRequestDtoV3.class);
            verify(authorityClientV3).activateCvcaRollover(eq(connectorInfo), sent.capture());
            assertThat(sent.getValue().getCvcaCertificate()).isEqualTo("Y3ZjYQ==");
            assertThat(sent.getValue().getMeta()).isSameAs(meta);
        }

        @Test
        void sendsTheCvcaWithoutMetadata_whenARolloverIsCancelledAndNoneIsStored() throws ConnectorException {
            // given
            List<MetadataAttribute> noMeta = List.of();

            // when
            adapter.cancelCvcaRollover(authority, raProfile, "Y3ZjYQ==", noMeta);

            // then
            ArgumentCaptor<CvcaRolloverRequestDtoV3> sent = ArgumentCaptor.forClass(CvcaRolloverRequestDtoV3.class);
            verify(authorityClientV3).cancelCvcaRollover(eq(connectorInfo), sent.capture());
            assertThat(sent.getValue().getCvcaCertificate()).isEqualTo("Y3ZjYQ==");
            assertThat(sent.getValue().getMeta()).isNull();
        }
    }
}

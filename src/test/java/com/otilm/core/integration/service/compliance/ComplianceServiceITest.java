package com.otilm.core.integration.service.compliance;

import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.verification.LoggedRequest;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.client.attribute.ResponseAttributeV2;
import com.otilm.api.model.client.compliance.v2.ComplianceInternalRuleRequestDto;
import com.otilm.api.model.client.compliance.v2.ComplianceProfileGroupsPatchRequestDto;
import com.otilm.api.model.client.compliance.v2.ComplianceProfileRulesPatchRequestDto;
import com.otilm.api.model.client.compliance.v2.ComplianceProfileUpdateRequestDto;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.v3.content.IntegerAttributeContentV3;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.connector.cryptography.enums.TokenInstanceStatus;
import com.otilm.api.model.connector.secrets.SecretType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateDetail;
import com.otilm.api.model.core.certificate.CertificateOperation;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.compliance.ComplianceRuleStatus;
import com.otilm.api.model.core.compliance.ComplianceStatus;
import com.otilm.api.model.core.compliance.v2.ComplianceCheckResultDto;
import com.otilm.api.model.core.compliance.v2.ComplianceCheckRuleDto;
import com.otilm.api.model.core.cryptography.key.KeyState;
import com.otilm.api.model.core.search.FilterConditionOperator;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.secret.SecretState;
import com.otilm.api.model.core.v2.ClientCertificateRenewRequestDto;
import com.otilm.api.model.core.workflows.ConditionItemDto;
import com.otilm.api.model.core.workflows.ConditionItemRequestDto;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.UnsupportedCertificateTypeException;
import com.otilm.core.certificate.type.X509CertificateTypeHandler;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.ComplianceProfile;
import com.otilm.core.dao.entity.ComplianceProfileAssociation;
import com.otilm.core.dao.entity.ComplianceProfileRule;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.Secret;
import com.otilm.core.dao.entity.SecretVersion;
import com.otilm.core.dao.entity.TokenInstanceReference;
import com.otilm.core.dao.entity.TokenProfile;
import com.otilm.core.dao.entity.VaultProfile;
import com.otilm.core.dao.repository.CertificateRequestRepository;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.dao.repository.CryptographicKeyRepository;
import com.otilm.core.dao.repository.SecretRepository;
import com.otilm.core.dao.repository.SecretVersionRepository;
import com.otilm.core.dao.repository.TokenInstanceReferenceRepository;
import com.otilm.core.dao.repository.TokenProfileRepository;
import com.otilm.core.dao.repository.VaultProfileRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.events.handlers.CertificateUploadedEventHandler;
import com.otilm.core.helpers.CertificateGeneratorHelper;
import com.otilm.core.messaging.model.CertificateUploadEventMessageData;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.compliance.ComplianceResultDto;
import com.otilm.core.model.compliance.ComplianceResultProviderRulesDto;
import com.otilm.core.model.compliance.ComplianceResultRulesDto;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.opa.dto.OpaRequestedResource;
import com.otilm.core.security.authz.opa.dto.OpaResourceAccessResult;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.service.CertificateExternalService;
import com.otilm.core.service.ComplianceExternalService;
import com.otilm.core.service.ComplianceInternalService;
import com.otilm.core.service.compliance.BaseComplianceTest;
import com.otilm.core.service.impl.ComplianceServiceImpl;
import com.otilm.core.service.v2.ClientOperationExternalService;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.CvcFixtures;
import com.otilm.core.util.builders.CertificateBuilder;
import com.otilm.core.util.builders.CertificateRequestEntityBuilder;
import com.otilm.core.util.builders.ComplianceProfileFixtures;
import com.otilm.core.util.seeders.ComplianceProfileSeeder;
import com.otilm.core.util.seeders.SecretSeeder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authorization.AuthorizationDeniedException;

import static com.otilm.core.util.RestrictedTypeHandlerFixtures.registryWithX509Lacking;
import static com.otilm.core.util.builders.CryptographicKeyBuilder.aCryptographicKey;
import static com.otilm.core.util.builders.CryptographicKeyItemBuilder.aKeyItem;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.when;

class ComplianceServiceITest extends BaseComplianceTest {

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private ComplianceProfileSeeder profileSeeder;

    @Autowired
    private SecretSeeder secretSeeder;

    @Autowired
    private ComplianceInternalService complianceService;

    @Autowired
    private ComplianceServiceImpl complianceServiceImpl;

    @Autowired
    private X509CertificateTypeHandler x509Handler;

    @Autowired
    private CertificateTypeHandlerRegistry typeHandlerRegistry;
    @Autowired
    private ComplianceExternalService complianceExternalService;

    @Autowired
    private CertificateExternalService certificateService;

    @Autowired
    private CertificateUploadedEventHandler certificateUploadedEventHandler;

    @Autowired
    private TokenProfileRepository tokenProfileRepository;

    @Autowired
    private TokenInstanceReferenceRepository tokenRepository;

    @Autowired
    private VaultProfileRepository vaultProfileRepository;

    @Autowired
    CryptographicKeyRepository cryptographicKeyRepository;

    @Autowired
    private SecretRepository secretRepository;

    @Autowired
    private CertificateRequestRepository certificateRequestRepository;

    @Autowired
    private CryptographicKeyItemRepository cryptographicKeyItemRepository;

    @Autowired
    private SecretVersionRepository secretVersionRepository;

    @Autowired
    ClientOperationExternalService clientOperationService;

    @Test
    void testCheckCompliance() throws Exception {
        var internalRuleAssoc = new ComplianceProfileRule();
        internalRuleAssoc.setComplianceProfile(complianceProfile);
        internalRuleAssoc.setComplianceProfileUuid(complianceProfile.getUuid());
        internalRuleAssoc.setResource(Resource.CERTIFICATE);
        internalRuleAssoc.setInternalRuleUuid(internalCertificateInvalidRuleUuid);
        complianceProfileRuleRepository.save(internalRuleAssoc);

        // add a V1 provider rule association to the seeded compliance profile
        var v1RuleAssoc = new ComplianceProfileRule();
        v1RuleAssoc.setComplianceProfile(complianceProfile);
        v1RuleAssoc.setComplianceProfileUuid(complianceProfile.getUuid());
        v1RuleAssoc.setResource(com.otilm.api.model.core.auth.Resource.CERTIFICATE);
        v1RuleAssoc.setConnectorUuid(connectorV1.getUuid());
        v1RuleAssoc.setKind(KIND_V1);
        v1RuleAssoc.setComplianceRuleUuid(complianceV1RuleUuid);
        complianceProfileRuleRepository.save(v1RuleAssoc);

        var v2RuleAssoc = new ComplianceProfileRule();
        v2RuleAssoc.setComplianceProfile(complianceProfile);
        v2RuleAssoc.setComplianceProfileUuid(complianceProfile.getUuid());
        v2RuleAssoc.setResource(Resource.CRYPTOGRAPHIC_KEY);
        v2RuleAssoc.setConnectorUuid(connectorV2.getUuid());
        v2RuleAssoc.setKind(KIND_V2);
        v2RuleAssoc.setComplianceRuleUuid(complianceV2RuleKeyUuid);
        complianceProfileRuleRepository.save(v2RuleAssoc);

        var v2GroupAssoc = new ComplianceProfileRule();
        v2GroupAssoc.setComplianceProfile(complianceProfile);
        v2GroupAssoc.setComplianceProfileUuid(complianceProfile.getUuid());
        v2GroupAssoc.setResource(com.otilm.api.model.core.auth.Resource.CERTIFICATE);
        v2GroupAssoc.setConnectorUuid(connectorV2.getUuid());
        v2GroupAssoc.setKind(KIND_V2);
        v2GroupAssoc.setComplianceGroupUuid(complianceV2Group2Uuid);
        complianceProfileRuleRepository.save(v2GroupAssoc);

        WireMock
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/v2/complianceProvider/%s/compliance".formatted(KIND_V2)))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody("""
                                        {
                                          "rules": [
                                            {
                                              "uuid": "%s",
                                              "name": "Rule1",
                                              "status": "nok"
                                            },
                                            {
                                              "uuid": "%s",
                                              "name": "Rule2",
                                              "status": "na"
                                            }
                                          ]
                                        }
                                        """.formatted(complianceV2RuleUuid, complianceV2Rule2Uuid))));

        WireMock
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/v1/complianceProvider/%s/compliance".formatted(KIND_V1)))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody("""
                                        {
                                          "status": "nok",
                                          "rules": [
                                            {
                                              "uuid": "%s",
                                              "name": "Rule1-V1",
                                              "status": "na"
                                            }
                                          ]
                                        }
                                        """.formatted(complianceV1RuleUuid))));

        // create and persist a certificate subject that belongs to the seeded RA profile
        var certificateChainInfo = CertificateGeneratorHelper
                .generateCertificateWithIssuer(KeyAlgorithm.RSA, "CN=Test-Ca", "CN=Test-EndEntity", null);
        X509Certificate x509Certificate = CertificateUtil
                .parseCertificate(certificateChainInfo.getCaCertificateBase64Encoded());
        String fingerprint = CertificateUtil.getThumbprint(x509Certificate);
        CertificateUploadEventMessageData eventData = CertificateUploadEventMessageData
                .builder()
                .certificateContent(certificateChainInfo.getCaCertificateBase64Encoded())
                .build();
        certificateUploadedEventHandler.handleEvent(CertificateUploadedEventHandler.constructEventMessage(eventData));
        x509Certificate = CertificateUtil.parseCertificate(certificateChainInfo.getEndEntityCertificateBase64Encoded());
        String fingerprint2 = CertificateUtil.getThumbprint(x509Certificate);
        eventData = CertificateUploadEventMessageData
                .builder()
                .certificateContent(certificateChainInfo.getEndEntityCertificateBase64Encoded())
                .build();
        certificateUploadedEventHandler.handleEvent(CertificateUploadedEventHandler.constructEventMessage(eventData));

        // run compliance check for the seeded profile (should include internal rules and both providers)
        List<SecuredUUID> uuids = List.of(SecuredUUID.fromUUID(complianceProfile.getUuid()));
        complianceService.checkCompliance(uuids, Resource.CERTIFICATE, null);

        // reload certificate and assert compliance result was stored
        Certificate certificate = certificateRepository.findByFingerprint(fingerprint).orElseThrow();
        ComplianceCheckResultDto complianceCheckResult = complianceService
                .getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid());
        Assertions
                .assertEquals(ComplianceStatus.NOT_CHECKED, complianceCheckResult.getStatus(),
                        "Compliance result status should be Not checked");
        Assertions
                .assertEquals(ComplianceStatus.NOT_CHECKED, certificate.getComplianceStatus(),
                        "Compliance status should be Not checked");

        Certificate certificate2 = certificateRepository.findByFingerprint(fingerprint2).orElseThrow();
        complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificate2.getUuid());
        complianceCheckResult = complianceService
                .getComplianceCheckResult(Resource.CERTIFICATE, certificate2.getUuid());
        Assertions
                .assertEquals(ComplianceStatus.NOT_CHECKED, complianceCheckResult.getStatus(),
                        "Compliance result status should be Not checked");
        Assertions
                .assertEquals(ComplianceStatus.NOT_CHECKED, certificate2.getComplianceStatus(),
                        "Compliance status should be Not checked");

        ComplianceResultDto complianceResult = new ComplianceResultDto();
        complianceResult.setProviderRules(null);
        complianceResult.setInternalRules(null);
        complianceResult.setStatus(ComplianceStatus.NOT_CHECKED);
        complianceResult.setTimestamp(OffsetDateTime.now());
        certificate.setComplianceResult(complianceResult);
        certificate.setRaProfileUuid(associatedRaProfileUuid);
        certificateRepository.save(certificate);
        complianceService.checkCompliance(uuids, Resource.CERTIFICATE, null);

        // check failed compliance with invalid internal rule and V1 and V2 provider rules
        complianceCheckResult = complianceService.getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid());
        Assertions
                .assertEquals(ComplianceStatus.FAILED, complianceCheckResult.getStatus(),
                        "Compliance result status should be Failed");
        Assertions.assertNotNull(complianceCheckResult.getMessage());

        complianceProfileRuleRepository.delete(internalRuleAssoc);

        complianceService.checkCompliance(uuids, Resource.CERTIFICATE, null);
        complianceCheckResult = complianceService.getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid());
        Assertions
                .assertEquals(ComplianceStatus.NOK, complianceCheckResult.getStatus(),
                        "Compliance result status should be Not Compliant");

        certificate2.setRaProfileUuid(associatedRaProfileUuid);
        certificateRepository.save(certificate2);
        complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificate2.getUuid());
        complianceCheckResult = complianceService
                .getComplianceCheckResult(Resource.CERTIFICATE, certificate2.getUuid());
        Assertions
                .assertEquals(ComplianceStatus.NOK, complianceCheckResult.getStatus(),
                        "Compliance result status should be Not Compliant");
        CertificateDetail certificate2Dto = certificateService
                .getCertificate(SecuredUUID.fromUUID(certificate2.getUuid()));
        // Expect 4 failed rules: 1 internal, 1 v1 provide0r rule, 2 v2 provider rules (one group with two rules)
        Assertions
                .assertEquals(3, certificate2Dto.getNonCompliantRules().size(),
                        "There should be 3 non-compliant rules, internal skipped");
        Assertions.assertEquals(4, complianceCheckResult.getFailedRules().size(), "There should be 4 failed rules");

        complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, associatedRaProfileUuid);

        // check compliance of cryptographic key
        TokenProfile tokenProfile = saveTokenProfile("Token Profile 1");

        ComplianceProfileAssociation complianceProfileAssociation = new ComplianceProfileAssociation();
        complianceProfileAssociation.setComplianceProfileUuid(complianceProfile.getUuid());
        complianceProfileAssociation.setResource(Resource.TOKEN_PROFILE);
        complianceProfileAssociation.setObjectUuid(tokenProfile.getUuid());
        complianceProfileAssociationRepository.save(complianceProfileAssociation);

        CryptographicKey key = cryptographicKeyRepository
                .findWithAssociationsByUuid(certificate.getKeyUuid())
                .orElseThrow();
        CryptographicKeyItem keyItem = key.getItems().iterator().next();

        Assertions
                .assertEquals(key.getUuid(),
                        complianceExternalService
                                .resolveComplianceAuthorizableObject(Resource.CRYPTOGRAPHIC_KEY_ITEM, keyItem.getUuid())
                                .getValue(),
                        "A key item must be authorized against its owning key, not its own UUID");
        key.setTokenProfileUuid(tokenProfile.getUuid());
        cryptographicKeyRepository.save(key);

        providerMock.stubCheckResponse("/v2/complianceProvider/%s/compliance".formatted(KIND_V2), 200, """
                {"rules":[{"uuid":"%s","name":"RuleKey","status":"ok"}]}
                """.formatted(complianceV2RuleKeyUuid));

        complianceService.checkCompliance(uuids, Resource.CRYPTOGRAPHIC_KEY, null);
        complianceCheckResult = complianceService
                .getComplianceCheckResult(Resource.CRYPTOGRAPHIC_KEY_ITEM, keyItem.getUuid());
        Assertions
                .assertEquals(ComplianceStatus.NA, complianceCheckResult.getStatus(),
                        "Compliance status should be Not applicable due to incompatible attributes setting");

        RequestAttributeV3 requestAttribute = new RequestAttributeV3();
        requestAttribute.setUuid(UUID.fromString("7ed00886-e706-11ec-8fea-0242ac120002"));
        requestAttribute.setName("KeyLength");
        requestAttribute.setContentType(AttributeContentType.INTEGER);
        requestAttribute.setContent(List.of(new IntegerAttributeContentV3(2048)));
        v2RuleAssoc.setAttributes(List.of(requestAttribute));
        complianceProfileRuleRepository.save(v2RuleAssoc);

        complianceService.checkResourceObjectCompliance(Resource.CRYPTOGRAPHIC_KEY, key.getUuid());
        complianceCheckResult = complianceService
                .getComplianceCheckResult(Resource.CRYPTOGRAPHIC_KEY_ITEM, keyItem.getUuid());
        Assertions
                .assertEquals(ComplianceStatus.OK, complianceCheckResult.getStatus(),
                        "Compliance status should be Compliant");

        complianceService.checkResourceObjectCompliance(Resource.CRYPTOGRAPHIC_KEY_ITEM, keyItem.getUuid());
        complianceCheckResult = complianceService
                .getComplianceCheckResult(Resource.CRYPTOGRAPHIC_KEY_ITEM, keyItem.getUuid());
        Assertions
                .assertEquals(ComplianceStatus.OK, complianceCheckResult.getStatus(),
                        "Compliance status should be Compliant");

        WireMock
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/v2/complianceProvider/%s/compliance".formatted(KIND_V2)))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody("""
                                        {
                                          "rules": [
                                            {
                                              "uuid": "%s",
                                              "name": "RuleKey",
                                              "status": "nok"
                                            }
                                          ]
                                        }
                                        """.formatted(complianceV2RuleKeyUuid))));

        complianceService.checkResourceObjectCompliance(Resource.TOKEN_PROFILE, tokenProfile.getUuid());
        complianceCheckResult = complianceService
                .getComplianceCheckResult(Resource.CRYPTOGRAPHIC_KEY_ITEM, keyItem.getUuid());
        Assertions
                .assertEquals(ComplianceStatus.NOK, complianceCheckResult.getStatus(),
                        "Compliance status should be Not Compliant");
    }

    @Test
    void testSecretCompliance() throws NotFoundException {
        // Check compliance for secret
        Secret secret = new Secret();
        secret.setName("secret");
        secret.setType(SecretType.BASIC_AUTH);
        secret.setState(SecretState.ACTIVE);
        secret.setSourceVaultProfileUuid(vaultProfileUuid);

        SecretVersion secretVersion = new SecretVersion();
        secretVersion.setVaultProfileUuid(vaultProfileUuid);
        secretVersion.setVersion(1);
        secretVersion.setFingerprint("fingerprint");
        secretVersionRepository.save(secretVersion);

        secret.setLatestVersion(secretVersion);
        secretRepository.save(secret);
        OffsetDateTime beforeTheCheck = OffsetDateTime.of(2020, 1, 1, 0, 0, 0, 0, ZoneOffset.UTC);
        jdbcTemplate
                .update("UPDATE " + dbSchema + ".secret SET i_upd = ? WHERE uuid = ?", beforeTheCheck,
                        secret.getUuid());

        Assertions
                .assertDoesNotThrow(() -> complianceExternalService
                        .checkResourceObjectsComplianceValidation(Resource.VAULT_PROFILE, List.of(vaultProfileUuid)));
        Assertions
                .assertDoesNotThrow(() -> complianceExternalService
                        .checkResourceObjectsComplianceValidation(Resource.SECRET, List.of(secret.getUuid())));
        complianceService.checkResourceObjectCompliance(Resource.SECRET, secret.getUuid());
        ComplianceCheckResultDto complianceCheckResult = complianceService
                .getComplianceCheckResult(Resource.SECRET, secret.getUuid());
        Assertions.assertEquals(ComplianceStatus.OK, complianceCheckResult.getStatus());
        Assertions
                .assertTrue(secretRepository
                        .findByUuid(secret.getUuid())
                        .orElseThrow()
                        .getUpdated()
                        .isAfter(beforeTheCheck), "A stored compliance result is a change of the secret");

        complianceService
                .checkCompliance(List.of(SecuredUUID.fromUUID(complianceProfile.getUuid())), Resource.SECRET, null);
        complianceCheckResult = complianceService.getComplianceCheckResult(Resource.SECRET, secret.getUuid());
        Assertions.assertEquals(ComplianceStatus.OK, complianceCheckResult.getStatus());
        OffsetDateTime lastUpdated = complianceCheckResult.getTimestamp();

        complianceService.checkResourceObjectCompliance(Resource.VAULT_PROFILE, vaultProfileUuid);
        complianceCheckResult = complianceService.getComplianceCheckResult(Resource.SECRET, secret.getUuid());
        Assertions.assertEquals(ComplianceStatus.OK, complianceCheckResult.getStatus());
        Assertions.assertNotEquals(lastUpdated, complianceCheckResult.getTimestamp());

        Assertions
                .assertEquals(secret.getUuid(),
                        complianceExternalService
                                .resolveComplianceAuthorizableObject(Resource.SECRET, secret.getUuid())
                                .getValue(),
                        "A secret is authorized against its own UUID");
    }

    @Test
    void resolveComplianceAuthorizableObjectMapsToOwningAuthorizableObject() {
        UUID certificateUuid = UUID.randomUUID();
        Assertions
                .assertEquals(certificateUuid,
                        complianceExternalService
                                .resolveComplianceAuthorizableObject(Resource.CERTIFICATE, certificateUuid)
                                .getValue(),
                        "A certificate is authorized against its own UUID");

        CertificateRequestEntity request = certificateRequestRepository
                .save(CertificateRequestEntityBuilder
                        .aCertificateRequest()
                        .withContent(Base64.getEncoder().encodeToString("CN=owned".getBytes(StandardCharsets.UTF_8)))
                        .build());
        Certificate owner = certificateRepository
                .save(CertificateBuilder
                        .aCertificate()
                        .withSerialNumber(UUID.randomUUID().toString())
                        .withFingerprint(UUID.randomUUID().toString())
                        .withCertificateRequest(request)
                        .withCertificateRequestUuid(request.getUuid())
                        .build());
        Assertions
                .assertEquals(owner.getUuid(),
                        complianceExternalService
                                .resolveComplianceAuthorizableObject(Resource.CERTIFICATE_REQUEST, request.getUuid())
                                .getValue(),
                        "A certificate request is authorized against the certificate it was submitted for");

        Assertions
                .assertNull(
                        complianceExternalService
                                .resolveComplianceAuthorizableObject(Resource.CERTIFICATE_REQUEST, UUID.randomUUID()),
                        "An unknown certificate request resolves to null (resource-level)");

        Assertions
                .assertNull(complianceExternalService
                        .resolveComplianceAuthorizableObject(Resource.CRYPTOGRAPHIC_KEY_ITEM, UUID.randomUUID()),
                        "An unknown key item resolves to null (resource-level); the body then throws NotFound post-authorization");

        Assertions
                .assertNull(complianceExternalService.resolveComplianceAuthorizableObject(Resource.CERTIFICATE, null),
                        "A null object UUID resolves to null (resource-level)");
    }

    @Test
    void checkResourceObjectsComplianceValidationDeniedWhenOpaRejectsCheckCompliance() {
        when(opaClient
                .checkResourceAccess(Mockito.any(), Mockito
                        .argThat(
                                req -> isRequestFor(req, Resource.COMPLIANCE_PROFILE, ResourceAction.CHECK_COMPLIANCE)),
                        Mockito.any(), Mockito.any()))
                .thenReturn(OpaResourceAccessResult.unauthorized());

        List<UUID> objectUuids = List.of(UUID.randomUUID());
        Assertions
                .assertThrows(AuthorizationDeniedException.class,
                        () -> complianceExternalService
                                .checkResourceObjectsComplianceValidation(Resource.CERTIFICATE, objectUuids),
                        "checkResourceObjectsComplianceValidation must enforce COMPLIANCE_PROFILE/CHECK_COMPLIANCE");
    }

    private static boolean isRequestFor(OpaRequestedResource requestedResource, Resource resource,
            ResourceAction action) {
        return requestedResource != null && requestedResource.getProperties() != null
                && resource.getCode().equals(requestedResource.getProperties().get("name"))
                && action.getCode().equals(requestedResource.getProperties().get("action"));
    }

    @Test
    void testCertificateRequestComplianceCheckBeforeIssue() throws Exception {
        stubAuthorityIssueEndpoints();

        var internalRuleAssoc = new ComplianceProfileRule();
        internalRuleAssoc.setComplianceProfile(complianceProfile);
        internalRuleAssoc.setComplianceProfileUuid(complianceProfile.getUuid());
        internalRuleAssoc.setResource(Resource.CERTIFICATE_REQUEST);
        internalRuleAssoc.setInternalRuleUuid(internalCertificateRequestRuleUuid);
        complianceProfileRuleRepository.save(internalRuleAssoc);

        var certificateChainInfo = CertificateGeneratorHelper
                .generateCertificateWithIssuer(KeyAlgorithm.RSA, "CN=Test-Ca-RSA", "CN=Test-EndEntity-RSA", null);
        X509Certificate x509Certificate = CertificateUtil
                .parseCertificate(certificateChainInfo.getEndEntityCertificateBase64Encoded());
        String fingerprint = CertificateUtil.getThumbprint(x509Certificate);
        CertificateUploadEventMessageData eventData = CertificateUploadEventMessageData
                .builder()
                .certificateContent(certificateChainInfo.getEndEntityCertificateBase64Encoded())
                .build();
        certificateUploadedEventHandler.handleEvent(CertificateUploadedEventHandler.constructEventMessage(eventData));
        Certificate certWithRsaKey = certificateRepository.findByFingerprint(fingerprint).orElseThrow();
        certWithRsaKey.setRaProfileUuid(associatedRaProfileUuid);
        certificateRepository.save(certWithRsaKey);

        KeyPair certWithRsaKeyPair = certificateChainInfo.getEndEntityCertificateKeyPair();
        String csr = CertificateGeneratorHelper
                .generateCsrBase64Der(certWithRsaKeyPair.getPrivate(), certWithRsaKeyPair.getPublic(),
                        "CN=Test-EndEntity-RSA", "SHA256WithRSA");
        ClientCertificateRenewRequestDto renewRequestDto = new ClientCertificateRenewRequestDto();
        renewRequestDto.setRequest(csr);
        var response = clientOperationService
                .renewCertificate(SecuredParentUUID.fromUUID(authorityUuid),
                        SecuredUUID.fromUUID(associatedRaProfileUuid), certWithRsaKey.getUuid().toString(),
                        renewRequestDto);

        Certificate renewedCert = certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow();
        Assertions
                .assertEquals(CertificateState.REQUESTED, renewedCert.getState(),
                        "Certificate should be in REQUESTED state");

        requireRequestKeyAlgorithm("ECDSA");
        response = clientOperationService
                .renewCertificate(SecuredParentUUID.fromUUID(authorityUuid),
                        SecuredUUID.fromUUID(associatedRaProfileUuid), certWithRsaKey.getUuid().toString(),
                        renewRequestDto);
        renewedCert = certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow();
        Assertions
                .assertEquals(CertificateState.REJECTED, renewedCert.getState(),
                        "Certificate should be in REJECTED state");
    }

    @Test
    void sameCsrRejectedUnderOneRaProfileIsNotRejectedUnderOneWithoutComplianceProfile() throws Exception {
        stubAuthorityIssueEndpoints();
        var internalRuleAssoc = new ComplianceProfileRule();
        internalRuleAssoc.setComplianceProfile(complianceProfile);
        internalRuleAssoc.setComplianceProfileUuid(complianceProfile.getUuid());
        internalRuleAssoc.setResource(Resource.CERTIFICATE_REQUEST);
        internalRuleAssoc.setInternalRuleUuid(internalCertificateRequestRuleUuid);
        complianceProfileRuleRepository.save(internalRuleAssoc);
        requireRequestKeyAlgorithm("ECDSA");

        var certificateChainInfo = CertificateGeneratorHelper
                .generateCertificateWithIssuer(KeyAlgorithm.RSA, "CN=Test-Ca-Shared", "CN=Test-EndEntity-Shared", null);
        X509Certificate x509Certificate = CertificateUtil
                .parseCertificate(certificateChainInfo.getEndEntityCertificateBase64Encoded());
        certificateUploadedEventHandler
                .handleEvent(CertificateUploadedEventHandler
                        .constructEventMessage(CertificateUploadEventMessageData
                                .builder()
                                .certificateContent(certificateChainInfo.getEndEntityCertificateBase64Encoded())
                                .build()));
        Certificate certificate = certificateRepository
                .findByFingerprint(CertificateUtil.getThumbprint(x509Certificate))
                .orElseThrow();
        certificate.setRaProfileUuid(associatedRaProfileUuid);
        certificateRepository.save(certificate);

        KeyPair keyPair = certificateChainInfo.getEndEntityCertificateKeyPair();
        ClientCertificateRenewRequestDto renewRequestDto = new ClientCertificateRenewRequestDto();
        renewRequestDto
                .setRequest(CertificateGeneratorHelper
                        .generateCsrBase64Der(keyPair.getPrivate(), keyPair.getPublic(), "CN=Test-EndEntity-Shared",
                                "SHA256WithRSA"));
        var rejected = clientOperationService
                .renewCertificate(SecuredParentUUID.fromUUID(authorityUuid),
                        SecuredUUID.fromUUID(associatedRaProfileUuid), certificate.getUuid().toString(),
                        renewRequestDto);
        Certificate rejectedCertificate = certificateRepository
                .findByUuid(UUID.fromString(rejected.getUuid()))
                .orElseThrow();
        Assertions.assertEquals(CertificateState.REJECTED, rejectedCertificate.getState());

        certificate.setRaProfileUuid(unassociatedRaProfileUuid);
        certificateRepository.save(certificate);
        var renewed = clientOperationService
                .renewCertificate(SecuredParentUUID.fromUUID(authorityUuid),
                        SecuredUUID.fromUUID(unassociatedRaProfileUuid), certificate.getUuid().toString(),
                        renewRequestDto);

        Certificate renewedCertificate = certificateRepository
                .findByUuid(UUID.fromString(renewed.getUuid()))
                .orElseThrow();
        Assertions
                .assertNotEquals(CertificateState.REJECTED, renewedCertificate.getState(),
                        "No compliance profile applies under the second RA profile");
        Assertions
                .assertNotEquals(rejectedCertificate.getCertificateRequestUuid(),
                        renewedCertificate.getCertificateRequestUuid());
        Assertions
                .assertEquals(ComplianceStatus.NOK,
                        complianceService
                                .getComplianceCheckResult(Resource.CERTIFICATE_REQUEST,
                                        rejectedCertificate.getCertificateRequestUuid())
                                .getStatus(),
                        "The request rejected under the first RA profile keeps its result");
    }

    private void stubAuthorityIssueEndpoints() {
        WireMock
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathEqualTo("/v2/authorityProvider/authorities/1l/certificates/issue/attributes"))
                        .willReturn(WireMock
                                .aResponse()
                                .withHeader("Content-Type", "application/json")
                                .withBody("[]")
                                .withStatus(200)));

        WireMock
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathEqualTo(
                                        "/v2/authorityProvider/authorities/1l/certificates/issue/attributes/validate"))
                        .willReturn(WireMock
                                .aResponse()
                                .withHeader("Content-Type", "application/json")
                                .withBody("true")
                                .withStatus(200)));

        WireMock
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/v2/authorityProvider/authorities/1l/certificates/issue"))
                        .willReturn(WireMock.aResponse().withHeader("Content-Type", "application/json").withBody("""
                                {
                                    "certificateData": "TEST-DATA"
                                }
                                """).withStatus(200)));
    }

    private void requireRequestKeyAlgorithm(String algorithm) throws Exception {
        var internalRules = complianceProfileService
                .getComplianceRules(null, null, Resource.CERTIFICATE_REQUEST, null, null);
        ConditionItemDto conditionItemDto = internalRules.getFirst().getConditionItems().getFirst();

        ConditionItemRequestDto conditionItemRequestDto = new ConditionItemRequestDto();
        conditionItemRequestDto.setFieldSource(conditionItemDto.getFieldSource());
        conditionItemRequestDto.setFieldIdentifier(conditionItemDto.getFieldIdentifier());
        conditionItemRequestDto.setOperator(conditionItemDto.getOperator());
        conditionItemRequestDto.setValue(List.of(algorithm));

        ComplianceInternalRuleRequestDto requestDto = new ComplianceInternalRuleRequestDto();
        requestDto.setName("TestInternalRuleCertRequest");
        requestDto.setResource(Resource.CERTIFICATE_REQUEST);
        requestDto.setConditionItems(List.of(conditionItemRequestDto));
        complianceProfileService.updateComplianceInternalRule(internalCertificateRequestRuleUuid, requestDto);
    }

    @Test
    void checkingACertificateNoComplianceProfileAppliesToClearsItsStoredResult() throws Exception {
        Certificate certificate = uploadCertificateWithStaleResult("CN=Test-Unassociated", unassociatedRaProfileUuid);

        complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificate.getUuid());

        Certificate checked = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        Assertions.assertEquals(ComplianceStatus.NOT_CHECKED, checked.getComplianceStatus());
        Assertions.assertNull(checked.getComplianceResult());
    }

    @Test
    void leavesTheStoredResultAsItIs_whenTheTypeOfTheCertificateDoesNotSupportComplianceChecks() throws Exception {
        // given
        Certificate certificate = uploadCertificateWithStaleResult("CN=Test-Unsupported", unassociatedRaProfileUuid);
        ComplianceStatus statusBefore = certificate.getComplianceStatus();
        complianceServiceImpl
                .setTypeHandlerRegistry(registryWithX509Lacking(x509Handler, CertificateOperation.CHECK_COMPLIANCE));

        // when
        try {
            complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificate.getUuid());
        } finally {
            complianceServiceImpl.setTypeHandlerRegistry(typeHandlerRegistry);
        }

        // then
        assertThat(certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(statusBefore);
    }

    @Test
    void leavesTheStoredResultAsItIs_whenCheckingTheRaProfileOfACertificateWhoseTypeHasNoComplianceCheck()
            throws Exception {
        // given — a profile without rules, which marks every certificate it checks compliant
        ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        Certificate certificate = uploadCertificateWithStaleResult("CN=Test-Unsupported-Profile",
                unassociatedRaProfileUuid);
        ComplianceStatus statusBefore = certificate.getComplianceStatus();
        complianceServiceImpl
                .setTypeHandlerRegistry(registryWithX509Lacking(x509Handler, CertificateOperation.CHECK_COMPLIANCE));

        // when
        try {
            complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, unassociatedRaProfileUuid);
        } finally {
            complianceServiceImpl.setTypeHandlerRegistry(typeHandlerRegistry);
        }

        // then
        assertThat(certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(statusBefore);
    }

    @Test
    void leavesTheStoredResultAsItIs_whenCheckingAComplianceProfileOfACertificateWhoseTypeHasNoComplianceCheck()
            throws Exception {
        // given — a profile without rules, which marks every certificate it checks compliant
        ComplianceProfile ruleLess = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        Certificate certificate = uploadCertificateWithStaleResult("CN=Test-Unsupported-By-Profile",
                unassociatedRaProfileUuid);
        ComplianceStatus statusBefore = certificate.getComplianceStatus();
        complianceServiceImpl
                .setTypeHandlerRegistry(registryWithX509Lacking(x509Handler, CertificateOperation.CHECK_COMPLIANCE));

        // when
        try {
            complianceService
                    .checkCompliance(List.of(SecuredUUID.fromUUID(ruleLess.getUuid())), Resource.CERTIFICATE, null);
        } finally {
            complianceServiceImpl.setTypeHandlerRegistry(typeHandlerRegistry);
        }

        // then
        assertThat(certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(statusBefore);
    }

    @Test
    void marksACvcCompliant_whenCheckingTheRaProfileOfAProfileWithoutRules() throws Exception {
        // given — a profile without rules, which marks every certificate it checks compliant
        ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        Certificate cvc = uploadCvcWithStaleResult(unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, unassociatedRaProfileUuid);

        // then
        assertThat(certificateRepository.findByUuid(cvc.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
    }

    @Test
    void doesNotCheckACvcAgainstAnX509ProviderRule_whenCheckingTheRaProfile() throws Exception {
        // given — a profile holding a provider rule written for X.509, which would fail every certificate it parses
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        var x509ProviderRule = new ComplianceProfileRule();
        x509ProviderRule.setComplianceProfile(profile);
        x509ProviderRule.setComplianceProfileUuid(profile.getUuid());
        x509ProviderRule.setResource(Resource.CERTIFICATE);
        x509ProviderRule.setType(CertificateType.X509.name());
        x509ProviderRule.setConnectorUuid(connectorV2.getUuid());
        x509ProviderRule.setKind(KIND_V2);
        x509ProviderRule.setComplianceRuleUuid(complianceV2RuleUuid);
        complianceProfileRuleRepository.save(x509ProviderRule);
        var complianceEndpoint = WireMock
                .postRequestedFor(WireMock.urlPathEqualTo("/v2/complianceProvider/%s/compliance".formatted(KIND_V2)));
        Certificate cvc = uploadCvcWithStaleResult(unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, unassociatedRaProfileUuid);

        // then
        assertThat(certificateRepository.findByUuid(cvc.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
        WireMock.verify(0, complianceEndpoint);
    }

    @Test
    void doesNotFailACvc_whenTheProviderOfAnX509RuleIsUnavailable() throws Exception {
        // given — the only rule of the provider is written for X.509, and the provider cannot be asked about its rules
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        var x509ProviderRule = new ComplianceProfileRule();
        x509ProviderRule.setComplianceProfile(profile);
        x509ProviderRule.setComplianceProfileUuid(profile.getUuid());
        x509ProviderRule.setResource(Resource.CERTIFICATE);
        x509ProviderRule.setType(CertificateType.X509.name());
        x509ProviderRule.setConnectorUuid(connectorV2.getUuid());
        x509ProviderRule.setKind(KIND_V2);
        x509ProviderRule.setComplianceRuleUuid(complianceV2RuleUuid);
        complianceProfileRuleRepository.save(x509ProviderRule);
        WireMock
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/v2/complianceProvider/%s/rules".formatted(KIND_V2)))
                        .willReturn(WireMock.aResponse().withStatus(503)));
        Certificate cvc = uploadCvcWithStaleResult(unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, unassociatedRaProfileUuid);

        // then
        assertThat(certificateRepository.findByUuid(cvc.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
    }

    @Test
    void doesNotCheckACvcAgainstTheX509RulesOfAProviderGroup_whenCheckingTheRaProfile() throws Exception {
        // given — a v1 provider group, which carries no type itself and holds a rule written for X.509
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        var groupAssociation = new ComplianceProfileRule();
        groupAssociation.setComplianceProfile(profile);
        groupAssociation.setComplianceProfileUuid(profile.getUuid());
        groupAssociation.setResource(Resource.CERTIFICATE);
        groupAssociation.setConnectorUuid(connectorV1.getUuid());
        groupAssociation.setKind(KIND_V1);
        groupAssociation.setComplianceGroupUuid(complianceV1GroupUuid);
        complianceProfileRuleRepository.save(groupAssociation);
        var complianceEndpoint = WireMock
                .postRequestedFor(WireMock.urlPathEqualTo("/v1/complianceProvider/%s/compliance".formatted(KIND_V1)));
        Certificate cvc = uploadCvcWithStaleResult(unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, unassociatedRaProfileUuid);

        // then
        assertThat(certificateRepository.findByUuid(cvc.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
        WireMock.verify(0, complianceEndpoint);
    }

    @Test
    void sendsATypedProviderRuleOnlyForTheX509Certificate_whenAnRaProfileHoldsACertificateAndACvc() throws Exception {
        // given
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        associateX509ProviderRule(profile);
        stubV2ComplianceCheck("ok");
        var complianceEndpoint = WireMock
                .postRequestedFor(WireMock.urlPathEqualTo("/v2/complianceProvider/%s/compliance".formatted(KIND_V2)));
        Certificate x509 = uploadCertificateWithStaleResult("CN=Test-Typed-Rule-X509", unassociatedRaProfileUuid);
        Certificate cvc = uploadCvcWithStaleResult(unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, unassociatedRaProfileUuid);

        // then
        assertThat(certificateRepository.findByUuid(x509.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
        assertThat(certificateRepository.findByUuid(cvc.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
        WireMock.verify(1, complianceEndpoint);
        WireMock.verify(1, complianceEndpoint.withRequestBody(WireMock.containing(complianceV2RuleUuid.toString())));
    }

    @Test
    void sendsOnlyTheMembersOfAV1GroupThatMatchTheType_whenAnRaProfileHoldsACertificateAndACvc() throws Exception {
        // given — a v1 group of one X.509 rule and one CVC rule
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        var cvcMemberUuid = UUID.randomUUID();
        stubV1GroupOfAnX509AndACvcRule(cvcMemberUuid);
        var groupAssociation = new ComplianceProfileRule();
        groupAssociation.setComplianceProfile(profile);
        groupAssociation.setComplianceProfileUuid(profile.getUuid());
        groupAssociation.setResource(Resource.CERTIFICATE);
        groupAssociation.setConnectorUuid(connectorV1.getUuid());
        groupAssociation.setKind(KIND_V1);
        groupAssociation.setComplianceGroupUuid(complianceV1GroupUuid);
        complianceProfileRuleRepository.save(groupAssociation);
        var complianceEndpoint = WireMock
                .postRequestedFor(WireMock.urlPathEqualTo("/v1/complianceProvider/%s/compliance".formatted(KIND_V1)));
        uploadCertificateWithStaleResult("CN=Test-V1-Group-X509", unassociatedRaProfileUuid);
        uploadCvcWithStaleResult(unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, unassociatedRaProfileUuid);

        // then
        List<String> requestBodies = WireMock
                .findAll(complianceEndpoint)
                .stream()
                .map(LoggedRequest::getBodyAsString)
                .toList();
        assertThat(requestBodies).hasSize(2);
        assertThat(requestBodies)
                .anySatisfy(body -> assertThat(body)
                        .contains(complianceV1Rule2Uuid.toString())
                        .doesNotContain(cvcMemberUuid.toString()));
        assertThat(requestBodies)
                .anySatisfy(body -> assertThat(body)
                        .contains(cvcMemberUuid.toString())
                        .doesNotContain(complianceV1Rule2Uuid.toString()));
    }

    @ParameterizedTest
    @CsvSource({"kindV1, 2048, 4096", "kindV1, 4096, 2048", "kindV2, 2048, 4096", "kindV2, 4096, 2048"})
    void reportsTheFailingKeyLength_whenTwoProfilesRequireDifferentLengths(String kind, int first, int second)
            throws Exception {
        // given
        var endpoint = stubKeyLengthProvider(kind);
        int failingLength = 4096;
        associateKeyLengthProfile(1, kind, first);
        associateKeyLengthProfile(2, kind, second);
        var certificate = uploadCertificateWithStaleResult("CN=Conflicting-Lengths", unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificate.getUuid());

        // then
        ComplianceCheckResultDto result = complianceService
                .getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid());
        assertFailedKeyLength(result, failingLength);
        verifyBothLengths(endpoint);
    }

    @Test
    void keepsTheStoredSummaryReadableByOlderNodes_whenAProfileRuleFails() throws Exception {
        // given
        stubKeyLengthProvider(KIND_V2);
        associateKeyLengthProfile(1, KIND_V2, 4096);
        var certificate = uploadCertificateWithStaleResult("CN=Compatible-Length", unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificate.getUuid());

        // then — the previous JSONB reader rejects every unknown property
        String json = jdbcTemplate
                .queryForObject("SELECT compliance_result::text FROM certificate WHERE uuid = ?", String.class,
                        certificate.getUuid());
        var summary = ObjectMapperFactory.jsonColumn().readTree(json).path("providerRules").get(0);
        assertThat(summary.fieldNames())
                .toIterable()
                .containsExactlyInAnyOrder("connectorUuid", "kind", "notCompliant", "notAvailable", "notApplicable");
        assertThat(summary.path("notCompliant").get(0).asText()).isEqualTo(complianceV2RuleUuid.toString());
    }

    @ParameterizedTest
    @CsvSource({
            "503, '{}'",
            "200, '{\"rules\":[]}'",
            "200, '{\"rules\":[{\"uuid\":\"%s\",\"name\":\"cus_key_length\"}]}'"})
    void retainsTheLastFailure_whenARecheckGetsNoRuleResult(int status, String body) throws Exception {
        // given
        var endpoint = stubKeyLengthProvider(KIND_V2);
        int requiredLength = 4096;
        var failing = associateKeyLengthProfile(1, KIND_V2, requiredLength);
        var passing = associateKeyLengthProfile(2, KIND_V2, 2048);
        var certificate = uploadCertificateWithStaleResult("CN=Interrupted-Length", unassociatedRaProfileUuid);
        complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificate.getUuid());
        providerMock.stubCheckResponse(endpoint, status, body.formatted(complianceV2RuleUuid));

        // when
        complianceService.checkCompliance(List.of(failing.getSecuredUuid()), Resource.CERTIFICATE, null);

        // then
        assertThat(certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.FAILED);

        // when
        stubKeyLengthProvider(KIND_V2);
        complianceService.checkCompliance(List.of(passing.getSecuredUuid()), Resource.CERTIFICATE, null);

        // then
        var result = complianceService.getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid());
        assertFailedKeyLength(result, requiredLength);
        assertThat(result.getMessage()).isNull();
    }

    @Test
    void reportsTheUnavailableMember_whenItAccountsForANoncompliantGroup() throws Exception {
        // given
        associateProviderGroup(KIND_V2);
        providerMock.stubCheckResponse("/v2/complianceProvider/%s/compliance".formatted(KIND_V2), 200, """
                {"status":"nok","rules":[{"uuid":"%s","name":"Rule2","status":"not_available"}]}
                """.formatted(complianceV2Rule2Uuid));
        var certificate = uploadCertificateWithStaleResult("CN=Unavailable-Member", unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificate.getUuid());

        // then
        Certificate checked = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        assertThat(checked.getComplianceStatus()).isEqualTo(ComplianceStatus.NOK);
        assertThat(checked.getComplianceResult().getProviderRules().getFirst().getNotAvailable())
                .containsExactly(complianceV2Rule2Uuid);
    }

    @ParameterizedTest
    @CsvSource({
            "kindV1, '{\"status\":\"nok\",\"rules\":[]}'",
            "kindV2, '{\"status\":\"nok\",\"rules\":[]}'",
            "kindV2, '{\"status\":\"nok\",\"rules\":[{\"uuid\":\"%s\",\"name\":\"Rule2\",\"status\":\"ok\"}]}'",
            "kindV1, '{\"status\":\"failed\",\"rules\":[]}'",
            "kindV2, '{\"status\":\"not_checked\",\"rules\":[]}'"})
    void retainsTheFailedMember_whenAGroupRecheckReturnsNoUsableVerdict(String kind, String response) throws Exception {
        // given
        boolean v1 = KIND_V1.equals(kind);
        var memberUuid = v1 ? complianceV1Rule2Uuid : complianceV2Rule2Uuid;
        var endpoint = (v1 ? "/v1" : "/v2") + "/complianceProvider/" + kind + "/compliance";
        var profile = associateProviderGroup(kind);
        providerMock.stubCheckResponse(endpoint, 200, """
                {"status":"nok","rules":[{"uuid":"%s","name":"Rule2","status":"nok"}]}
                """.formatted(memberUuid));
        var certificate = uploadCertificateWithStaleResult("CN=Group-Recheck", unassociatedRaProfileUuid);
        complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificate.getUuid());
        providerMock.stubCheckResponse(endpoint, 200, response.formatted(memberUuid));

        // when
        complianceService.checkCompliance(List.of(profile.getSecuredUuid()), Resource.CERTIFICATE, null);

        // then
        Certificate checked = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        assertThat(checked.getComplianceStatus()).isEqualTo(ComplianceStatus.FAILED);
        assertThat(checked.getComplianceResult().getProviderRules().getFirst().getNotCompliant())
                .containsExactly(memberUuid);
        assertThat(checked.getComplianceProfileFailures().providers().getFirst().rules().get(memberUuid))
                .singleElement()
                .satisfies(failure -> {
                    assertThat(failure.profileUuid()).isEqualTo(profile.getUuid());
                    assertThat(failure.profileRuleUuid()).isNull();
                    assertThat(failure.status()).isEqualTo(ComplianceRuleStatus.NOK);
                });
    }

    @ParameterizedTest
    @CsvSource({"internal, false", "provider, false", "internal, true", "provider, true"})
    void clearsTheFailure_whenTheLastProfileDropsTheRule(String source, boolean shared) throws Exception {
        // given
        var first = profileSeeder.associateWithRaProfile(UUID.randomUUID(), unassociatedRaProfileUuid);
        var last = shared ? profileSeeder.associateWithRaProfile(UUID.randomUUID(), unassociatedRaProfileUuid) : first;
        var certificate = uploadCertificateWithStaleResult("CN=Rule-Removal", unassociatedRaProfileUuid);
        var removal = new ComplianceProfileRulesPatchRequestDto();
        removal.setRemoval(true);
        var profiles = shared ? List.of(first, last) : List.of(first);
        if (source.equals("internal")) {
            removal.setRuleUuid(internalCertificateRuleUuid);
            profiles.forEach(profile -> associateInternalRule(profile, internalCertificateRuleUuid));
        } else {
            removal.setRuleUuid(complianceV2RuleUuid);
            removal.setConnectorUuid(connectorV2.getUuid());
            removal.setKind(KIND_V2);
            profiles.forEach(this::associateX509ProviderRule);
            stubV2ComplianceCheck("nok");
        }
        complianceService
                .checkCompliance(profiles.stream().map(ComplianceProfile::getSecuredUuid).toList(), null, null);
        assertOnlyFailure(certificate, removal.getRuleUuid());
        if (shared) {
            complianceProfileService.patchComplianceProfileRules(first.getSecuredUuid(), removal);
            complianceService.checkCompliance(List.of(first.getSecuredUuid()), null, null);
            assertOnlyFailure(certificate, removal.getRuleUuid());
            var details = certificateRepository
                    .findByUuid(certificate.getUuid())
                    .orElseThrow()
                    .getComplianceProfileFailures();
            var owners = source.equals("internal") ? details.internalRules() : details.providers().getFirst().rules();
            assertThat(owners.get(removal.getRuleUuid()))
                    .singleElement()
                    .satisfies(failure -> assertThat(failure.profileUuid()).isEqualTo(last.getUuid()));
        }
        complianceProfileService.patchComplianceProfileRules(last.getSecuredUuid(), removal);

        // when
        complianceService.checkCompliance(List.of(last.getSecuredUuid()), null, null);

        // then
        assertCompliantWithoutFailures(certificate);
    }

    @Test
    void clearsTheFailedMember_whenTheProfileDropsTheProviderGroup() throws Exception {
        // given
        var profile = associateProviderGroup(KIND_V2);
        providerMock.stubCheckResponse("/v2/complianceProvider/%s/compliance".formatted(KIND_V2), 200, """
                {"status":"nok","rules":[{"uuid":"%s","name":"Rule2","status":"nok"}]}
                """.formatted(complianceV2Rule2Uuid));
        var certificate = uploadCertificateWithStaleResult("CN=Removed-Group", unassociatedRaProfileUuid);
        complianceService.checkCompliance(List.of(profile.getSecuredUuid()), null, null);
        assertOnlyFailure(certificate, complianceV2Rule2Uuid);
        var removal = new ComplianceProfileGroupsPatchRequestDto();
        removal.setRemoval(true);
        removal.setConnectorUuid(connectorV2.getUuid());
        removal.setKind(KIND_V2);
        removal.setGroupUuid(complianceV2Group2Uuid);
        complianceProfileService.patchComplianceProfileGroups(profile.getSecuredUuid(), removal);
        var metadata = WireMock
                .postRequestedFor(WireMock.urlPathEqualTo("/v2/complianceProvider/%s/rules".formatted(KIND_V2)));
        int requestsBeforeRecheck = WireMock.findAll(metadata).size();

        // when
        complianceService.checkCompliance(List.of(profile.getSecuredUuid()), null, null);

        // then
        assertCompliantWithoutFailures(certificate);
        WireMock.verify(requestsBeforeRecheck, metadata);
    }

    @ParameterizedTest
    @ValueSource(strings = {"patch", "replace"})
    void clearsTheFailure_whenOnlyThePassingRuleRemains(String edit) throws Exception {
        // given
        var profile = profileSeeder.associateWithRaProfile(UUID.randomUUID(), unassociatedRaProfileUuid);
        var certificate = uploadCertificateWithStaleResult("CN=Keep-Passing", unassociatedRaProfileUuid);
        addPrivateKeyItem(certificate.getKeyUuid());
        var passingRule = internalCertificateRule2Uuid;
        associateInternalRule(profile, passingRule);
        associateInternalRule(profile, internalCertificateRuleUuid);
        complianceService.checkCompliance(List.of(profile.getSecuredUuid()), Resource.CERTIFICATE, null);
        assertOnlyFailure(certificate, internalCertificateRuleUuid);
        if (edit.equals("replace")) {
            var replacement = new ComplianceProfileUpdateRequestDto();
            replacement.setInternalRules(Set.of(passingRule));
            complianceProfileService.updateComplianceProfile(profile.getSecuredUuid(), replacement);
        } else {
            var removal = new ComplianceProfileRulesPatchRequestDto();
            removal.setRuleUuid(internalCertificateRuleUuid);
            removal.setRemoval(true);
            complianceProfileService.patchComplianceProfileRules(profile.getSecuredUuid(), removal);
        }

        // when
        complianceService.checkCompliance(List.of(profile.getSecuredUuid()), Resource.CERTIFICATE, null);

        // then
        assertCompliantWithoutFailures(certificate);
    }

    @Test
    void clearsOnlyUnassignedLegacyFailures_whenAnotherProfileAppliesDirectly() throws Exception {
        // given
        var profile = profileSeeder.associateWithRaProfile(UUID.randomUUID(), unassociatedRaProfileUuid);
        var certificate = uploadCertificateWithStaleResult("CN=Legacy-Removal", unassociatedRaProfileUuid);
        var direct = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.CERTIFICATE, certificate.getUuid());
        associateInternalRule(direct, internalCertificateRuleUuid);
        var legacy = createStoredFailureOfInternalRule(internalCertificateRuleUuid);
        legacy.getInternalRules().getNotApplicable().add(internalCertificateRule2Uuid);
        legacy.setProviderRules(createStoredResultWithUnavailableGroup(complianceV1GroupUuid).getProviderRules());
        certificate.setComplianceResult(legacy);
        certificateRepository.save(certificate);

        // when
        complianceService.checkCompliance(List.of(profile.getSecuredUuid()), Resource.CERTIFICATE, null);

        // then
        assertOnlyFailure(certificate, internalCertificateRuleUuid);
        ComplianceResultDto saved = certificateRepository
                .findByUuid(certificate.getUuid())
                .orElseThrow()
                .getComplianceResult();
        assertThat(saved.getInternalRules().getNotApplicable()).isEmpty();
    }

    @Test
    void clearsOnlyUnassignedLegacyFailures_whenAnotherProfileAppliesThroughTheRaProfile() throws Exception {
        // given
        var inherited = profileSeeder.associateWithRaProfile(UUID.randomUUID(), unassociatedRaProfileUuid);
        associateX509ProviderRule(inherited);
        var certificate = uploadCertificateWithStaleResult("CN=Legacy-Provider", unassociatedRaProfileUuid);
        var direct = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.CERTIFICATE, certificate.getUuid());
        var legacy = createStoredFailureOfProviderRule(complianceV2RuleUuid);
        legacy.getProviderRules().getFirst().getNotCompliant().add(complianceV2Rule2Uuid);
        certificate.setComplianceResult(legacy);
        certificateRepository.save(certificate);

        // when
        complianceService.checkCompliance(List.of(direct.getSecuredUuid()), Resource.CERTIFICATE, null);

        // then
        assertOnlyFailure(certificate, complianceV2RuleUuid);
    }

    @Test
    void clearsTheLegacyFailureOfAnUnrelatedRule_whenAGroupOfTheSameProviderStillApplies() throws Exception {
        // given
        var selected = profileSeeder.associateWithRaProfile(UUID.randomUUID(), unassociatedRaProfileUuid);
        associateProviderGroup(KIND_V1);
        stubV1GroupOfAnX509AndACvcRule(UUID.randomUUID());
        var certificate = uploadCertificateWithStaleResult("CN=Legacy-Members", unassociatedRaProfileUuid);
        var legacy = createStoredResultWithUnavailableGroup(complianceV1GroupUuid);
        var provider = legacy.getProviderRules().getFirst();
        provider.getNotAvailable().clear();
        provider.getNotCompliant().addAll(Set.of(complianceV1RuleUuid, complianceV1Rule2Uuid));
        certificate.setComplianceResult(legacy);
        certificateRepository.save(certificate);

        // when
        complianceService.checkCompliance(List.of(selected.getSecuredUuid()), Resource.CERTIFICATE, null);

        // then
        assertOnlyFailure(certificate, complianceV1Rule2Uuid);
    }

    @Test
    void preservesTheLegacyFailure_whenGroupMembershipCannotBeEstablished() throws Exception {
        // given
        var selected = profileSeeder.associateWithRaProfile(UUID.randomUUID(), unassociatedRaProfileUuid);
        associateProviderGroup(KIND_V2);
        var certificate = uploadCertificateWithStaleResult("CN=Legacy-Outage", unassociatedRaProfileUuid);
        certificate.setComplianceResult(createStoredFailureOfProviderRule(complianceV2Rule2Uuid));
        certificateRepository.save(certificate);
        providerMock.stubCheckResponse("/v2/complianceProvider/%s/rules".formatted(KIND_V2), 503, "{}");

        // when
        complianceService.checkCompliance(List.of(selected.getSecuredUuid()), Resource.CERTIFICATE, null);

        // then
        var checked = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        assertThat(checked.getComplianceStatus()).isEqualTo(ComplianceStatus.NOK);
        assertThat(checked.getComplianceResult().getProviderRules().getFirst().getNotCompliant())
                .containsExactly(complianceV2Rule2Uuid);
    }

    @Test
    void keepsTheLegacyFailureOfTheRequestRule_whenTheRaProfileStillAppliesIt() {
        // given
        var request = CertificateRequestEntityBuilder
                .aCertificateRequest()
                .withContent(Base64.getEncoder().encodeToString("CN=Legacy".getBytes(StandardCharsets.UTF_8)))
                .build();
        var legacy = createStoredFailureOfInternalRule(internalCertificateRequestRuleUuid);
        legacy.getInternalRules().getNotAvailable().add(UUID.randomUUID());
        request.setComplianceStatus(ComplianceStatus.NOK);
        request.setComplianceResult(legacy);
        certificateRequestRepository.save(request);
        var certificate = CertificateBuilder
                .aCertificate()
                .withSerialNumber(UUID.randomUUID().toString())
                .withFingerprint(UUID.randomUUID().toString())
                .withState(CertificateState.REQUESTED)
                .withCertificateRequest(request)
                .withCertificateRequestUuid(request.getUuid())
                .build();
        certificate.setRaProfileUuid(unassociatedRaProfileUuid);
        certificateRepository.save(certificate);
        var inherited = profileSeeder.associateWithRaProfile(UUID.randomUUID(), unassociatedRaProfileUuid);
        var rule = new ComplianceProfileRule();
        rule.setComplianceProfileUuid(inherited.getUuid());
        rule.setResource(Resource.CERTIFICATE_REQUEST);
        rule.setInternalRuleUuid(internalCertificateRequestRuleUuid);
        complianceProfileRuleRepository.save(rule);
        var direct = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.CERTIFICATE_REQUEST, request.getUuid());

        // when
        complianceService.checkCompliance(List.of(direct.getSecuredUuid()), Resource.CERTIFICATE_REQUEST, null);

        // then
        var checked = certificateRequestRepository.findByUuid(request.getUuid()).orElseThrow();
        assertThat(checked.getComplianceStatus()).isEqualTo(ComplianceStatus.NOK);
        assertThat(checked.getComplianceResult().getInternalRules().getNotCompliant())
                .containsExactly(internalCertificateRequestRuleUuid);
        assertThat(checked.getComplianceResult().getInternalRules().getNotAvailable()).isEmpty();
    }

    @Test
    void keepsTheLegacyFailureOnAKeyItem_whenItsKeyStillAppliesTheRule() {
        // given
        var item = seedKeyItemWithStaleResult();
        var legacy = createStoredFailureOfProviderRule(complianceV2RuleKeyUuid);
        legacy.getProviderRules().getFirst().getNotApplicable().add(UUID.randomUUID());
        item.setComplianceResult(legacy);
        cryptographicKeyItemRepository.save(item);
        var onKey = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.CRYPTOGRAPHIC_KEY, item.getKeyUuid());
        var rule = new ComplianceProfileRule();
        rule.setComplianceProfileUuid(onKey.getUuid());
        rule.setResource(Resource.CRYPTOGRAPHIC_KEY);
        rule.setConnectorUuid(connectorV2.getUuid());
        rule.setKind(KIND_V2);
        rule.setComplianceRuleUuid(complianceV2RuleKeyUuid);
        complianceProfileRuleRepository.save(rule);
        var direct = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.CRYPTOGRAPHIC_KEY_ITEM, item.getUuid());

        // when
        complianceService.checkCompliance(List.of(direct.getSecuredUuid()), Resource.CRYPTOGRAPHIC_KEY, null);

        // then
        CryptographicKeyItem checked = cryptographicKeyItemRepository.findByUuid(item.getUuid()).orElseThrow();
        assertThat(checked.getComplianceStatus()).isEqualTo(ComplianceStatus.NOK);
        var provider = checked.getComplianceResult().getProviderRules().getFirst();
        assertThat(provider.getNotCompliant()).containsExactly(complianceV2RuleKeyUuid);
        assertThat(provider.getNotApplicable()).isEmpty();
    }

    @Test
    void clearsTheLastLegacyFailureOfASecret_whenItsVaultProfileHasNoRules() {
        // given
        var secret = secretSeeder.seedSecret("Legacy", SecretType.BASIC_AUTH, SecretState.ACTIVE, true, "fingerprint");
        secret.setComplianceStatus(ComplianceStatus.NOK);
        secret.setComplianceResult(createStoredFailureOfInternalRule(internalSecretRuleUuid));
        secretRepository.save(secret);
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.VAULT_PROFILE, secret.getSourceVaultProfileUuid());

        // when
        complianceService.checkCompliance(List.of(profile.getSecuredUuid()), Resource.SECRET, null);

        // then
        Secret checked = secretRepository.findByUuid(secret.getUuid()).orElseThrow();
        assertThat(checked.getComplianceStatus()).isEqualTo(ComplianceStatus.OK);
        assertThat(checked.getComplianceResult().getInternalRules().getNotCompliant()).isEmpty();
    }

    @Test
    void retainsTheInternalFailure_whenTheProviderRecheckFailsAfterRemoval() throws Exception {
        // given
        var profile = profileSeeder.associateWithRaProfile(UUID.randomUUID(), unassociatedRaProfileUuid);
        var certificate = uploadCertificateWithStaleResult("CN=Incomplete-Recheck", unassociatedRaProfileUuid);
        associateInternalRule(profile, internalCertificateRuleUuid);
        complianceService.checkCompliance(List.of(profile.getSecuredUuid()), null, null);
        assertOnlyFailure(certificate, internalCertificateRuleUuid);
        var removal = new ComplianceProfileRulesPatchRequestDto();
        removal.setRuleUuid(internalCertificateRuleUuid);
        removal.setRemoval(true);
        complianceProfileService.patchComplianceProfileRules(profile.getSecuredUuid(), removal);
        associateX509ProviderRule(profile);
        providerMock.stubCheckResponse("/v2/complianceProvider/%s/compliance".formatted(KIND_V2), 503, "{}");

        // when
        complianceService.checkCompliance(List.of(profile.getSecuredUuid()), null, null);

        // then
        ComplianceCheckResultDto result = complianceService
                .getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid());
        assertThat(result.getStatus()).isEqualTo(ComplianceStatus.FAILED);
        assertThat(result.getFailedRules())
                .extracting(ComplianceCheckRuleDto::getUuid)
                .containsExactly(internalCertificateRuleUuid);
    }

    @Test
    void retainsAGroupMemberFailure_whenAnotherProfileDropsTheSameRule() throws Exception {
        // given
        var direct = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        associateX509ProviderRule(direct);
        var grouped = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        var association = new ComplianceProfileRule();
        association.setComplianceProfileUuid(grouped.getUuid());
        association.setResource(Resource.CERTIFICATE);
        association.setConnectorUuid(connectorV2.getUuid());
        association.setKind(KIND_V2);
        association.setComplianceGroupUuid(complianceV2Group2Uuid);
        complianceProfileRuleRepository.save(association);
        stubV2ComplianceCheck("nok");
        var certificate = uploadCertificateWithStaleResult("CN=Overlapping-Group", unassociatedRaProfileUuid);
        complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificate.getUuid());
        var rule = complianceProfileRuleRepository
                .findByComplianceProfileUuidAndConnectorUuidAndKindAndComplianceRuleUuid(direct.getUuid(),
                        connectorV2.getUuid(), KIND_V2, complianceV2RuleUuid)
                .orElseThrow();
        complianceProfileRuleRepository.delete(rule);

        // when
        complianceService.checkCompliance(List.of(direct.getSecuredUuid()), Resource.CERTIFICATE, null);

        // then
        var result = complianceService.getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid());
        assertThat(result.getStatus()).isEqualTo(ComplianceStatus.NOK);
        assertThat(result.getFailedRules()).singleElement().satisfies(failure -> {
            assertThat(failure.getUuid()).isEqualTo(complianceV2RuleUuid);
            assertThat(failure.getStatus()).isEqualTo(ComplianceRuleStatus.NOK);
        });

        // when
        stubV2ComplianceCheck("ok");
        complianceService.checkCompliance(List.of(grouped.getSecuredUuid()), Resource.CERTIFICATE, null);

        // then
        assertThat(complianceService.getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid()).getStatus())
                .isEqualTo(ComplianceStatus.OK);
    }

    @Test
    void sendsTwoConfigurationsSeparately_whenAProfileRepeatsARuleWithDifferentParameters() throws Exception {
        // given
        var endpoint = stubKeyLengthProvider(KIND_V2);
        int failingLength = 4096;
        var profile = associateKeyLengthProfile(1, KIND_V2, 2048);
        associateKeyLengthRule(profile, KIND_V2, failingLength);
        var certificate = uploadCertificateWithStaleResult("CN=Two-Configurations", unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificate.getUuid());

        // then
        assertFailedKeyLength(complianceService.getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid()),
                failingLength);
        verifyBothLengths(endpoint);
    }

    @Test
    void omitsAmbiguousAttributes_whenALegacyFailureDoesNotIdentifyTheProfile() {
        // given
        stubKeyLengthProvider(KIND_V2);
        associateKeyLengthProfile(1, KIND_V2, 2048);
        associateKeyLengthProfile(2, KIND_V2, 4096);
        var legacy = createStoredFailureOfProviderRule(complianceV2RuleUuid);

        // when
        ComplianceCheckResultDto result = complianceService
                .getComplianceCheckResult(Resource.CERTIFICATE, UUID.randomUUID(), legacy);

        // then
        assertThat(result.getStatus()).isEqualTo(ComplianceStatus.NOK);
        assertThat(result.getFailedRules()).singleElement().satisfies(rule -> {
            assertThat(rule.getName()).isEqualTo("cus_key_length");
            assertThat(rule.getStatus()).isEqualTo(ComplianceRuleStatus.NOK);
            assertThat(rule.getAttributes()).isNullOrEmpty();
        });
    }

    @Test
    void listsBothFailingLengths_whenTwoConfigurationsOfTheSameRuleFail() throws Exception {
        // given
        stubKeyLengthProvider(KIND_V2);
        int firstLength = 4096;
        int secondLength = 8192;
        var first = associateKeyLengthProfile(1, KIND_V2, firstLength);
        var second = associateKeyLengthProfile(2, KIND_V2, secondLength);
        var certificate = uploadCertificateWithStaleResult("CN=Both-Lengths", unassociatedRaProfileUuid);

        // when
        complianceService
                .checkCompliance(List.of(first.getSecuredUuid(), second.getSecuredUuid()), Resource.CERTIFICATE, null);

        // then
        ComplianceCheckResultDto result = complianceService
                .getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid());
        assertThat(result.getStatus()).isEqualTo(ComplianceStatus.NOK);
        assertThat(result.getFailedRules())
                .extracting(rule -> (Integer) ((ResponseAttributeV2) rule.getAttributes().getFirst())
                        .getContent()
                        .getFirst()
                        .getData())
                .containsExactlyInAnyOrder(firstLength, secondLength);
    }

    @Test
    void keepsTheOtherProfilesFailure_whenRecheckingOnlyThePassingKeyLength() throws Exception {
        // given
        stubKeyLengthProvider(KIND_V2);
        var passing = associateKeyLengthProfile(1, KIND_V2, 2048);
        int requiredLength = 4096;
        var failing = associateKeyLengthProfile(2, KIND_V2, requiredLength);
        var certificate = uploadCertificateWithStaleResult("CN=Partial-Length", unassociatedRaProfileUuid);
        complianceService.checkCompliance(List.of(failing.getSecuredUuid()), Resource.CERTIFICATE, null);

        // when
        complianceService.checkCompliance(List.of(passing.getSecuredUuid()), Resource.CERTIFICATE, null);

        // then
        ComplianceCheckResultDto result = complianceService
                .getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid());
        assertFailedKeyLength(result, requiredLength);
    }

    @Test
    void retainsTheSharedFailure_whenOnlyOneProfileIsCorrected() throws Exception {
        // given
        var endpoint = stubKeyLengthProvider(KIND_V2);
        int sharedLength = 4096;
        var first = associateKeyLengthProfile(1, KIND_V2, sharedLength);
        var second = associateKeyLengthProfile(2, KIND_V2, sharedLength);
        var certificate = uploadCertificateWithStaleResult("CN=Shared-Length", unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, unassociatedRaProfileUuid);

        // then
        WireMock.verify(1, WireMock.postRequestedFor(WireMock.urlPathEqualTo(endpoint)));
        assertFailedKeyLength(complianceService.getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid()),
                sharedLength);

        // when
        replaceKeyLengthAndRecheck(first, 2048);

        // then
        assertFailedKeyLength(complianceService.getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid()),
                sharedLength);

        // when
        replaceKeyLengthAndRecheck(second, 2048);

        // then
        ComplianceCheckResultDto corrected = complianceService
                .getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid());
        assertThat(corrected.getStatus()).isEqualTo(ComplianceStatus.OK);
        assertThat(corrected.getFailedRules()).isEmpty();
    }

    @Test
    void showsTheStrongestStatus_whenIdenticalRulesWereRecheckedSeparately() throws Exception {
        // given
        int requiredLength = 4096;
        stubKeyLengthProvider(KIND_V2);
        var first = associateKeyLengthProfile(1, KIND_V2, requiredLength);
        var second = associateKeyLengthProfile(2, KIND_V2, requiredLength);
        var certificate = uploadCertificateWithStaleResult("CN=Mixed-Statuses", unassociatedRaProfileUuid);
        stubV2ComplianceCheck("na");
        complianceService.checkCompliance(List.of(first.getSecuredUuid()), Resource.CERTIFICATE, null);
        stubV2ComplianceCheck("nok");

        // when
        complianceService.checkCompliance(List.of(second.getSecuredUuid()), Resource.CERTIFICATE, null);

        // then
        assertFailedKeyLength(complianceService.getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid()),
                requiredLength);

        // when — editing the second profile deletes its old association
        var failed = complianceProfileRuleRepository
                .findByComplianceProfileUuidAndConnectorUuidAndKindAndComplianceRuleUuid(second.getUuid(),
                        connectorV2.getUuid(), KIND_V2, complianceV2RuleUuid)
                .orElseThrow();
        complianceProfileRuleRepository.delete(failed);
        var result = complianceService.getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid());

        // then
        assertThat(result.getStatus()).isEqualTo(ComplianceStatus.NOK);
        assertThat(result.getFailedRules())
                .extracting(rule -> rule.getStatus())
                .containsExactlyInAnyOrder(ComplianceRuleStatus.NA, ComplianceRuleStatus.NOK);
        assertThat(result.getFailedRules())
                .filteredOn(rule -> rule.getStatus() == ComplianceRuleStatus.NOK)
                .singleElement()
                .satisfies(rule -> assertThat(rule.getAttributes()).isNullOrEmpty());
    }

    @Test
    void ignoresStaleProfileDetails_whenAnOlderNodeReplacesTheSummary() throws Exception {
        // given
        stubKeyLengthProvider(KIND_V2);
        associateKeyLengthProfile(1, KIND_V2, 2048);
        associateKeyLengthProfile(2, KIND_V2, 4096);
        var certificate = uploadCertificateWithStaleResult("CN=Newer-Summary", unassociatedRaProfileUuid);
        complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificate.getUuid());
        var legacy = createStoredFailureOfProviderRule(complianceV2RuleUuid);
        legacy.setTimestamp(OffsetDateTime.now().plusMinutes(1));
        jdbcTemplate
                .update("UPDATE certificate SET compliance_result = ?::jsonb WHERE uuid = ?",
                        ObjectMapperFactory.jsonColumn().writeValueAsString(legacy), certificate.getUuid());

        // when
        var result = complianceService.getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid());

        // then
        assertThat(result.getStatus()).isEqualTo(ComplianceStatus.NOK);
        assertThat(result.getFailedRules())
                .singleElement()
                .satisfies(rule -> assertThat(rule.getAttributes()).isNullOrEmpty());
    }

    @Test
    void sendsAProviderRuleOnce_whenTheProfileHoldsItTwice() throws Exception {
        // given
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        associateX509ProviderRule(profile);
        associateX509ProviderRule(profile);
        stubV2ComplianceCheck("ok");
        var complianceEndpoint = WireMock
                .postRequestedFor(WireMock.urlPathEqualTo("/v2/complianceProvider/%s/compliance".formatted(KIND_V2)));
        uploadCertificateWithStaleResult("CN=Test-Duplicate-Rule", unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, unassociatedRaProfileUuid);

        // then
        String requestBody = WireMock.findAll(complianceEndpoint).getFirst().getBodyAsString();
        assertThat(requestBody.split(complianceV2RuleUuid.toString(), -1)).hasSize(2);
    }

    @Test
    void marksACertificateCompliant_whenTheProviderReportsItsRuleAsPassedInACheckOfTheProfile() throws Exception {
        // given
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        associateX509ProviderRule(profile);
        stubV2ComplianceCheck("ok");
        Certificate x509 = uploadCertificateWithStaleResult("CN=Test-Passed-Rule", unassociatedRaProfileUuid);

        // when
        complianceService.checkCompliance(List.of(SecuredUUID.fromUUID(profile.getUuid())), Resource.CERTIFICATE, null);

        // then
        assertThat(certificateRepository.findByUuid(x509.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
    }

    @Test
    void leavesAnIssuedCvcAsItIs_whenOnlyCertificateRequestsAreChecked() throws Exception {
        // given — a profile without rules, which marks every certificate it checks compliant
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        Certificate cvc = uploadCvcWithStaleResult(unassociatedRaProfileUuid);

        // when
        complianceService
                .checkCompliance(List.of(SecuredUUID.fromUUID(profile.getUuid())), Resource.CERTIFICATE_REQUEST,
                        CertificateType.CVC.getCode());

        // then
        assertThat(certificateRepository.findByUuid(cvc.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.NOK);
    }

    @Test
    void marksACertificateNotCompliant_whenTheProviderNoLongerListsTheGroupOfTheProfile() throws Exception {
        // given
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        var groupAssociation = new ComplianceProfileRule();
        groupAssociation.setComplianceProfile(profile);
        groupAssociation.setComplianceProfileUuid(profile.getUuid());
        groupAssociation.setResource(Resource.CERTIFICATE);
        groupAssociation.setConnectorUuid(connectorV1.getUuid());
        groupAssociation.setKind(KIND_V1);
        groupAssociation.setComplianceGroupUuid(UUID.randomUUID());
        complianceProfileRuleRepository.save(groupAssociation);
        Certificate x509 = uploadCertificateWithStaleResult("CN=Test-Unlisted-Group", unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, unassociatedRaProfileUuid);

        // then
        assertThat(certificateRepository.findByUuid(x509.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.NOK);
    }

    @Test
    void doesNotSendAnUntypedProviderRuleToACvc_whenTheProviderRestrictsItToX509() throws Exception {
        // given — the profile stores no type for the rule, while the provider now offers it for X.509 only
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        var untypedRule = new ComplianceProfileRule();
        untypedRule.setComplianceProfile(profile);
        untypedRule.setComplianceProfileUuid(profile.getUuid());
        untypedRule.setResource(Resource.CERTIFICATE);
        untypedRule.setConnectorUuid(connectorV2.getUuid());
        untypedRule.setKind(KIND_V2);
        untypedRule.setComplianceRuleUuid(complianceV2RuleUuid);
        complianceProfileRuleRepository.save(untypedRule);
        var complianceEndpoint = WireMock
                .postRequestedFor(WireMock.urlPathEqualTo("/v2/complianceProvider/%s/compliance".formatted(KIND_V2)));
        Certificate cvc = uploadCvcWithStaleResult(unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, unassociatedRaProfileUuid);

        // then
        assertThat(certificateRepository.findByUuid(cvc.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.NA);
        WireMock.verify(0, complianceEndpoint);
    }

    @Test
    void checksACvc_whenTheKindOfAnX509RuleIsNoLongerOfferedByItsConnector() throws Exception {
        // given — the connector was reconnected without the kind the rule was written for
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        var retiredKindRule = new ComplianceProfileRule();
        retiredKindRule.setComplianceProfile(profile);
        retiredKindRule.setComplianceProfileUuid(profile.getUuid());
        retiredKindRule.setResource(Resource.CERTIFICATE);
        retiredKindRule.setType(CertificateType.X509.name());
        retiredKindRule.setConnectorUuid(connectorV2.getUuid());
        retiredKindRule.setKind("retiredKind");
        retiredKindRule.setComplianceRuleUuid(complianceV2RuleUuid);
        complianceProfileRuleRepository.save(retiredKindRule);
        Certificate cvc = uploadCvcWithStaleResult(unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, unassociatedRaProfileUuid);

        // then
        assertThat(certificateRepository.findByUuid(cvc.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
    }

    @Test
    void dropsTheStoredFailureOfARuleOfAnotherType_whenAProfileIsChecked() throws Exception {
        // given — an X.509 certificate that holds a failure stored for a rule written for CVCs
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        var cvcRule = new ComplianceProfileRule();
        cvcRule.setComplianceProfile(profile);
        cvcRule.setComplianceProfileUuid(profile.getUuid());
        cvcRule.setResource(Resource.CERTIFICATE);
        cvcRule.setType(CertificateType.CVC.name());
        cvcRule.setConnectorUuid(connectorV2.getUuid());
        cvcRule.setKind(KIND_V2);
        cvcRule.setComplianceRuleUuid(complianceV2RuleUuid);
        complianceProfileRuleRepository.save(cvcRule);
        Certificate x509 = uploadCertificateWithStaleResult("CN=Test-Stored-Failure", unassociatedRaProfileUuid);
        x509.setComplianceResult(createStoredFailureOfProviderRule(complianceV2RuleUuid));
        certificateRepository.save(x509);

        // when
        complianceService.checkCompliance(List.of(SecuredUUID.fromUUID(profile.getUuid())), Resource.CERTIFICATE, null);

        // then
        assertThat(certificateRepository.findByUuid(x509.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
    }

    @Test
    void marksACertificateCompliant_whenTheProviderListsAGroupAgainThatWasMissingInTheStoredResult() throws Exception {
        // given — a stored result that holds the group as not available, which the provider lists again
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        stubV1GroupOfAnX509AndACvcRule(UUID.randomUUID());
        var groupAssociation = new ComplianceProfileRule();
        groupAssociation.setComplianceProfile(profile);
        groupAssociation.setComplianceProfileUuid(profile.getUuid());
        groupAssociation.setResource(Resource.CERTIFICATE);
        groupAssociation.setConnectorUuid(connectorV1.getUuid());
        groupAssociation.setKind(KIND_V1);
        groupAssociation.setComplianceGroupUuid(complianceV1GroupUuid);
        complianceProfileRuleRepository.save(groupAssociation);
        Certificate x509 = uploadCertificateWithStaleResult("CN=Test-Group-Back", unassociatedRaProfileUuid);
        x509.setComplianceResult(createStoredResultWithUnavailableGroup(complianceV1GroupUuid));
        certificateRepository.save(x509);

        // when
        complianceService.checkCompliance(List.of(SecuredUUID.fromUUID(profile.getUuid())), Resource.CERTIFICATE, null);

        // then
        assertThat(certificateRepository.findByUuid(x509.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
    }

    @Test
    void dropsTheStoredFailureOfAnInternalRule_whenTheEditedRuleNoLongerAppliesToTheCvc() throws Exception {
        // given — a CVC that failed the rule while it read a shared field, and the rule now reads an X.509-only one
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        UUID editedRuleUuid = createInternalRule(FilterField.KEY_USAGE, List.of("DIGITAL_SIGNATURE"));
        associateInternalRule(profile, editedRuleUuid);
        Certificate cvc = uploadCvcWithStaleResult(unassociatedRaProfileUuid);
        cvc.setComplianceResult(createStoredFailureOfInternalRule(editedRuleUuid));
        certificateRepository.save(cvc);

        // when
        complianceService.checkCompliance(List.of(SecuredUUID.fromUUID(profile.getUuid())), Resource.CERTIFICATE, null);

        // then
        assertThat(certificateRepository.findByUuid(cvc.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
    }

    @Test
    void doesNotFailACvc_whenAnInternalRuleReadsAnX509OnlyField() throws Exception {
        // given — a rule on the key usage of an X.509 certificate, which a CVC does not have
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        associateInternalRule(profile, createInternalRule(FilterField.KEY_USAGE, List.of("DIGITAL_SIGNATURE")));
        Certificate cvc = uploadCvcWithStaleResult(unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, unassociatedRaProfileUuid);

        // then
        assertThat(certificateRepository.findByUuid(cvc.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
    }

    @Test
    void marksACvcNotCompliant_whenAnInternalRuleOnAFieldEveryCertificateHasFailsIt() throws Exception {
        // given — a rule on the key size, which every certificate has, that the CVC does not satisfy
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        associateInternalRule(profile, internalCertificateRuleUuid);
        Certificate cvc = uploadCvcWithStaleResult(unassociatedRaProfileUuid);

        // when
        complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, unassociatedRaProfileUuid);

        // then
        assertThat(certificateRepository.findByUuid(cvc.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.NOK);
    }

    @Test
    void marksACertificateCompliant_whenItsKeyHoldsThePrivateKeyAnInternalRuleRequires() throws Exception {
        // given — the shared internal rule that requires a private key, and an uploaded certificate whose key has one
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        associateInternalRule(profile, internalCertificateRule2Uuid);
        Certificate certificate = uploadCertificateWithStaleResult("CN=Test-PrivateKey", unassociatedRaProfileUuid);
        addPrivateKeyItem(certificate.getKeyUuid());

        // when
        complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificate.getUuid());

        // then
        assertThat(certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
    }

    @Test
    void checksACvcAgainstAnInternalRule_whenOnlyTheCvcTypeIsChecked() throws Exception {
        // given — a rule on the key size, which is stored without a type and which the CVC does not satisfy
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        associateInternalRule(profile, internalCertificateRuleUuid);
        Certificate cvc = uploadCvcWithStaleResult(unassociatedRaProfileUuid);
        cvc.setComplianceStatus(ComplianceStatus.OK);
        certificateRepository.save(cvc);

        // when
        complianceService
                .checkCompliance(List.of(SecuredUUID.fromUUID(profile.getUuid())), Resource.CERTIFICATE,
                        CertificateType.CVC.getCode());

        // then
        assertThat(certificateRepository.findByUuid(cvc.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.NOK);
    }

    @Test
    void leavesACvcAsItIs_whenOnlyTheX509TypeIsChecked() throws Exception {
        // given — a profile without rules, which marks every certificate it checks compliant
        var profile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        Certificate x509 = uploadCertificateWithStaleResult("CN=Test-Typed-X509", unassociatedRaProfileUuid);
        Certificate cvc = uploadCvcWithStaleResult(unassociatedRaProfileUuid);

        // when
        complianceService
                .checkCompliance(List.of(SecuredUUID.fromUUID(profile.getUuid())), Resource.CERTIFICATE,
                        CertificateType.X509.getCode());

        // then
        assertThat(certificateRepository.findByUuid(x509.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
        assertThat(certificateRepository.findByUuid(cvc.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.NOK);
    }

    @Test
    void checksTheSupportedCertificateAndLeavesTheOther_whenOnlyOneOfTheSelectionHasAComplianceCheck()
            throws Exception {
        // given — a profile without rules, which marks every certificate it checks compliant
        ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, unassociatedRaProfileUuid);
        Certificate supported = uploadCertificateWithStaleResult("CN=Test-Mixed-Supported", unassociatedRaProfileUuid);
        Certificate unsupported = uploadCertificateWithStaleResult("CN=Test-Mixed-Unsupported",
                unassociatedRaProfileUuid);
        ComplianceStatus staleStatus = unsupported.getComplianceStatus();
        CertificateTypeHandlerRegistry mixedSupport = spy(typeHandlerRegistry);
        doReturn(false)
                .when(mixedSupport)
                .supports(argThat(certificate -> certificate.getUuid().equals(unsupported.getUuid())),
                        eq(CertificateOperation.CHECK_COMPLIANCE));
        complianceServiceImpl.setTypeHandlerRegistry(mixedSupport);
        List<UUID> selection = List.of(supported.getUuid(), unsupported.getUuid());

        // when
        try {
            complianceExternalService.checkResourceObjectsComplianceValidation(Resource.CERTIFICATE, selection);
            complianceExternalService.checkResourceObjectsComplianceAsync(Resource.CERTIFICATE, selection);
        } finally {
            complianceServiceImpl.setTypeHandlerRegistry(typeHandlerRegistry);
        }

        // then
        assertThat(certificateRepository.findByUuid(supported.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
        assertThat(certificateRepository.findByUuid(unsupported.getUuid()).orElseThrow().getComplianceStatus())
                .isEqualTo(staleStatus);
    }

    @Test
    void refusesNamingTheOperation_whenNoneOfTheCertificatesToCheckHasAComplianceCheck() throws Exception {
        // given
        var unsupported = CertificateOperation.CHECK_COMPLIANCE;
        Certificate certificate = uploadCertificateWithStaleResult("CN=Test-Unsupported-Explicit",
                unassociatedRaProfileUuid);
        complianceServiceImpl.setTypeHandlerRegistry(registryWithX509Lacking(x509Handler, unsupported));

        // when
        ThrowingCallable check = () -> complianceExternalService
                .checkResourceObjectsComplianceValidation(Resource.CERTIFICATE, List.of(certificate.getUuid()));

        // then
        try {
            assertThatThrownBy(check)
                    .isInstanceOf(UnsupportedCertificateTypeException.class)
                    .hasMessageContaining(unsupported.getLabel());
        } finally {
            complianceServiceImpl.setTypeHandlerRegistry(typeHandlerRegistry);
        }
    }

    @Test
    void checkingACertificateKeepsTheResultOfAComplianceProfileAssociatedWithItDirectly() throws Exception {
        Certificate certificate = uploadCertificateWithStaleResult("CN=Test-Direct", unassociatedRaProfileUuid);
        ComplianceProfileAssociation direct = new ComplianceProfileAssociation();
        direct.setComplianceProfileUuid(complianceProfile.getUuid());
        direct.setResource(Resource.CERTIFICATE);
        direct.setObjectUuid(certificate.getUuid());
        complianceProfileAssociationRepository.save(direct);

        complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificate.getUuid());

        Assertions
                .assertEquals(ComplianceStatus.NOK,
                        certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getComplianceStatus(),
                        "Only a check of the directly associated profile replaces its result");
    }

    @Test
    void checkingACertificateOnlyRuleLessComplianceProfilesApplyToMarksItCompliant() throws Exception {
        ComplianceProfile ruleLess = new ComplianceProfile();
        ruleLess.setName("RuleLessProfile");
        complianceProfileRepository.save(ruleLess);
        ComplianceProfileAssociation association = new ComplianceProfileAssociation();
        association.setComplianceProfileUuid(ruleLess.getUuid());
        association.setResource(Resource.RA_PROFILE);
        association.setObjectUuid(unassociatedRaProfileUuid);
        complianceProfileAssociationRepository.save(association);
        Certificate certificate = uploadCertificateWithStaleResult("CN=Test-RuleLess", unassociatedRaProfileUuid);

        complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, certificate.getUuid());

        Assertions
                .assertEquals(ComplianceStatus.OK,
                        certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getComplianceStatus());
    }

    @Test
    void checkingARuleLessComplianceProfileMarksTheCertificatesItAppliesToCompliant() throws Exception {
        ComplianceProfile ruleLess = new ComplianceProfile();
        ruleLess.setName("RuleLessProfileChecked");
        complianceProfileRepository.save(ruleLess);
        ComplianceProfileAssociation association = new ComplianceProfileAssociation();
        association.setComplianceProfileUuid(ruleLess.getUuid());
        association.setResource(Resource.RA_PROFILE);
        association.setObjectUuid(unassociatedRaProfileUuid);
        complianceProfileAssociationRepository.save(association);
        Certificate certificate = uploadCertificateWithStaleResult("CN=Test-RuleLessProfileCheck",
                unassociatedRaProfileUuid);

        complianceService.checkCompliance(List.of(SecuredUUID.fromUUID(ruleLess.getUuid())), null, null);

        Assertions
                .assertEquals(ComplianceStatus.OK,
                        certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getComplianceStatus(),
                        "A check of the profile agrees with a check of the certificate");
    }

    @Test
    void checkingASecretNoComplianceProfileAppliesToClearsItsStoredResult() {
        complianceProfileAssociationRepository
                .findDistinctByResourceAndObjectUuid(Resource.VAULT_PROFILE, vaultProfileUuid)
                .forEach(complianceProfileAssociationRepository::delete);
        SecretVersion secretVersion = new SecretVersion();
        secretVersion.setVaultProfileUuid(vaultProfileUuid);
        secretVersion.setVersion(1);
        secretVersion.setFingerprint("fingerprint");
        secretVersionRepository.save(secretVersion);
        Secret secret = new Secret();
        secret.setName("secret");
        secret.setType(SecretType.BASIC_AUTH);
        secret.setState(SecretState.ACTIVE);
        secret.setSourceVaultProfileUuid(vaultProfileUuid);
        secret.setLatestVersion(secretVersion);
        secret.setComplianceStatus(ComplianceStatus.NOK);
        secret.setComplianceResult(staleComplianceResult());
        secretRepository.save(secret);

        complianceService.checkResourceObjectCompliance(Resource.SECRET, secret.getUuid());

        Secret checked = secretRepository.findByUuid(secret.getUuid()).orElseThrow();
        Assertions.assertEquals(ComplianceStatus.NOT_CHECKED, checked.getComplianceStatus());
        Assertions.assertNull(checked.getComplianceResult());
    }

    @Test
    void checkingAKeyNoComplianceProfileAppliesToClearsTheStoredResultOfItsItems() {
        CryptographicKeyItem keyItem = seedKeyItemWithStaleResult();

        complianceService.checkResourceObjectCompliance(Resource.CRYPTOGRAPHIC_KEY, keyItem.getKeyUuid());

        assertNotChecked(keyItem);

        markStale(keyItem);
        complianceService.checkResourceObjectCompliance(Resource.CRYPTOGRAPHIC_KEY_ITEM, keyItem.getUuid());

        assertNotChecked(keyItem);
    }

    @Test
    void checkingAKeyItemKeepsTheResultOfAComplianceProfileAssociatedWithItsKey() {
        CryptographicKeyItem keyItem = seedKeyItemWithStaleResult();
        ComplianceProfileAssociation direct = new ComplianceProfileAssociation();
        direct.setComplianceProfileUuid(complianceProfile.getUuid());
        direct.setResource(Resource.CRYPTOGRAPHIC_KEY);
        direct.setObjectUuid(keyItem.getKeyUuid());
        complianceProfileAssociationRepository.save(direct);

        complianceService.checkResourceObjectCompliance(Resource.CRYPTOGRAPHIC_KEY_ITEM, keyItem.getUuid());

        Assertions
                .assertEquals(ComplianceStatus.NOK,
                        cryptographicKeyItemRepository
                                .findByUuid(keyItem.getUuid())
                                .orElseThrow()
                                .getComplianceStatus(),
                        "Only a check of the profile associated with the key replaces its result");
    }

    @Test
    void checkingACertificateNotYetIssuedClearsTheStoredResultOfItsRequest() {
        CertificateRequestEntity request = CertificateRequestEntityBuilder
                .aCertificateRequest()
                .withContent(Base64.getEncoder().encodeToString("CN=pending".getBytes(StandardCharsets.UTF_8)))
                .build();
        request.setComplianceStatus(ComplianceStatus.NOK);
        request.setComplianceResult(staleComplianceResult());
        request = certificateRequestRepository.save(request);
        Certificate pending = CertificateBuilder
                .aCertificate()
                .withSerialNumber(UUID.randomUUID().toString())
                .withFingerprint(UUID.randomUUID().toString())
                .withState(CertificateState.REQUESTED)
                .withCertificateRequest(request)
                .withCertificateRequestUuid(request.getUuid())
                .build();
        pending.setRaProfileUuid(unassociatedRaProfileUuid);
        pending = certificateRepository.save(pending);

        complianceService.checkResourceObjectCompliance(Resource.CERTIFICATE, pending.getUuid());

        CertificateRequestEntity checked = certificateRequestRepository.findByUuid(request.getUuid()).orElseThrow();
        Assertions.assertEquals(ComplianceStatus.NOT_CHECKED, checked.getComplianceStatus());
        Assertions.assertNull(checked.getComplianceResult());
    }

    /** A key with no token profile, so no compliance profile applies to its item through one. */
    private CryptographicKeyItem seedKeyItemWithStaleResult() {
        CryptographicKey key = cryptographicKeyRepository.save(aCryptographicKey().withName("ProfilelessKey").build());
        CryptographicKeyItem keyItem = aKeyItem()
                .withName("ProfilelessKeyItem")
                .withType(KeyType.PUBLIC_KEY)
                .withState(KeyState.ACTIVE)
                .build();
        keyItem.setKey(key);
        keyItem.setComplianceStatus(ComplianceStatus.NOK);
        keyItem.setComplianceResult(staleComplianceResult());
        return cryptographicKeyItemRepository.save(keyItem);
    }

    private void markStale(CryptographicKeyItem keyItem) {
        CryptographicKeyItem stored = cryptographicKeyItemRepository.findByUuid(keyItem.getUuid()).orElseThrow();
        stored.setComplianceStatus(ComplianceStatus.NOK);
        stored.setComplianceResult(staleComplianceResult());
        cryptographicKeyItemRepository.save(stored);
    }

    private void assertNotChecked(CryptographicKeyItem keyItem) {
        CryptographicKeyItem checked = cryptographicKeyItemRepository.findByUuid(keyItem.getUuid()).orElseThrow();
        Assertions.assertEquals(ComplianceStatus.NOT_CHECKED, checked.getComplianceStatus());
        Assertions.assertNull(checked.getComplianceResult());
    }

    private Certificate uploadCertificateWithStaleResult(String subjectDn, UUID raProfileUuid) throws Exception {
        var certificateChainInfo = CertificateGeneratorHelper
                .generateCertificateWithIssuer(KeyAlgorithm.RSA, "CN=Test-Ca", subjectDn, null);
        certificateUploadedEventHandler
                .handleEvent(CertificateUploadedEventHandler
                        .constructEventMessage(CertificateUploadEventMessageData
                                .builder()
                                .certificateContent(certificateChainInfo.getEndEntityCertificateBase64Encoded())
                                .build()));
        Certificate certificate = certificateRepository
                .findByFingerprint(CertificateUtil
                        .getThumbprint(CertificateUtil
                                .parseCertificate(certificateChainInfo.getEndEntityCertificateBase64Encoded())))
                .orElseThrow();
        certificate.setRaProfileUuid(raProfileUuid);
        certificate.setComplianceStatus(ComplianceStatus.NOK);
        certificate.setComplianceResult(staleComplianceResult());
        return certificateRepository.save(certificate);
    }

    private static ComplianceResultDto staleComplianceResult() {
        ComplianceResultDto result = new ComplianceResultDto();
        result.setStatus(ComplianceStatus.NOK);
        result.setTimestamp(OffsetDateTime.now());
        return result;
    }

    @Test
    void testGetComplianceCheckResult_withInternalAndProviderRules() {
        // prepare compliance result with one failing internal rule and one failing provider rule (v2)
        ComplianceResultDto complianceResult = new ComplianceResultDto();
        complianceResult.setStatus(null);
        complianceResult.setTimestamp(null);

        ComplianceResultRulesDto internal = new ComplianceResultRulesDto();
        internal.setNotCompliant(new HashSet<>(List.of(internalCertificateRuleUuid)));
        internal.setNotApplicable(new HashSet<>());
        internal.setNotAvailable(new HashSet<>());
        complianceResult.setInternalRules(internal);

        ComplianceResultProviderRulesDto provider = new ComplianceResultProviderRulesDto();
        provider.setConnectorUuid(connectorV2.getUuid());
        provider.setKind(KIND_V2);
        provider.setNotCompliant(new HashSet<>(List.of(complianceV2RuleUuid)));
        provider.setNotApplicable(new HashSet<>());
        provider.setNotAvailable(new HashSet<>());
        complianceResult.setProviderRules(List.of(provider));

        // objectUuid only used for logging in implementation; use random
        UUID objectUuid = UUID.randomUUID();

        ComplianceCheckResultDto result = complianceService
                .getComplianceCheckResult(Resource.CERTIFICATE, objectUuid, complianceResult);

        Assertions.assertNotNull(result);
        // Expect two failed rules: one internal and one provider
        Assertions.assertEquals(2, result.getFailedRules().size());
        Set<UUID> found = new HashSet<>();
        for (ComplianceCheckRuleDto dto : result.getFailedRules()) {
            found.add(dto.getUuid());
        }
        Assertions.assertTrue(found.contains(internalCertificateRuleUuid));
        Assertions.assertTrue(found.contains(complianceV2RuleUuid));
    }

    @Test
    void testGetComplianceCheckResult_statusMapping_NOK_NA_NOT_AVAILABLE() {
        ComplianceResultDto complianceResult = new ComplianceResultDto();

        ComplianceResultProviderRulesDto provider = new ComplianceResultProviderRulesDto();
        provider.setConnectorUuid(connectorV2.getUuid());
        provider.setKind(KIND_V2);

        // use three different provider rules (v2)
        UUID rNok = complianceV2RuleUuid;
        UUID rNa = complianceV2Rule2Uuid;
        UUID rNotAvailable = UUID.randomUUID(); // not present in provider responses -> mapped as NOT_AVAILABLE

        provider.setNotCompliant(new HashSet<>(List.of(rNok)));
        provider.setNotApplicable(new HashSet<>(List.of(rNa)));
        provider.setNotAvailable(new HashSet<>(List.of(rNotAvailable)));
        complianceResult.setProviderRules(List.of(provider));

        ComplianceCheckResultDto result = complianceService
                .getComplianceCheckResult(Resource.CERTIFICATE, UUID.randomUUID(), complianceResult);

        Assertions.assertEquals(3, result.getFailedRules().size());

        Set<ComplianceRuleStatus> statuses = new HashSet<>();
        for (ComplianceCheckRuleDto dto : result.getFailedRules()) {
            statuses.add(dto.getStatus());
        }

        Assertions.assertTrue(statuses.contains(ComplianceRuleStatus.NOK));
        Assertions.assertTrue(statuses.contains(ComplianceRuleStatus.NA));
        Assertions.assertTrue(statuses.contains(ComplianceRuleStatus.NOT_AVAILABLE));
    }

    @Test
    void testMultipleProviders_resultsFromV1AndV2() {
        ComplianceResultDto complianceResult = new ComplianceResultDto();
        complianceResult.setProviderRules(null);
        complianceResult.setInternalRules(null);
        Assertions
                .assertDoesNotThrow(() -> complianceService
                        .getComplianceCheckResult(Resource.CERTIFICATE, UUID.randomUUID(), complianceResult));

        ComplianceResultProviderRulesDto p1 = new ComplianceResultProviderRulesDto();
        p1.setConnectorUuid(connectorV1.getUuid());
        p1.setKind(KIND_V1);
        p1.setNotCompliant(new HashSet<>(List.of(complianceV1RuleUuid)));
        p1.setNotApplicable(new HashSet<>());
        p1.setNotAvailable(new HashSet<>());

        ComplianceResultProviderRulesDto p2 = new ComplianceResultProviderRulesDto();
        p2.setConnectorUuid(connectorV2.getUuid());
        p2.setKind(KIND_V2);
        p2.setNotCompliant(new HashSet<>(List.of(complianceV2RuleUuid)));
        p2.setNotApplicable(new HashSet<>());
        p2.setNotAvailable(new HashSet<>());

        complianceResult.setProviderRules(List.of(p1, p2));

        ComplianceCheckResultDto result = complianceService
                .getComplianceCheckResult(Resource.CERTIFICATE, UUID.randomUUID(), complianceResult);

        // Expect two provider rules present in failed rules
        Set<UUID> found = new HashSet<>();
        for (ComplianceCheckRuleDto dto : result.getFailedRules()) {
            found.add(dto.getUuid());
        }
        Assertions.assertTrue(found.contains(complianceV1RuleUuid));
        Assertions.assertTrue(found.contains(complianceV2RuleUuid));
    }

    @Test
    void testCheckComplianceValidation() {
        // check validation of compliance check request
        List<SecuredUUID> uuids = List.of(SecuredUUID.fromUUID(UUID.randomUUID()));
        Assertions
                .assertThrows(ValidationException.class,
                        () -> complianceExternalService.checkComplianceValidation(uuids, null, "SOME_TYPE"),
                        "Resource must be specified");
        Assertions
                .assertThrows(ValidationException.class,
                        () -> complianceService.checkCompliance(uuids, null, "SOME_TYPE"),
                        "Resource must be specified");
        Assertions
                .assertThrows(ValidationException.class,
                        () -> complianceExternalService.checkComplianceValidation(uuids, Resource.NONE, "SOME_TYPE"),
                        "Resource cannot be NONE, has to be compliance subject or has compliance profiles");
        Assertions
                .assertThrows(ValidationException.class,
                        () -> complianceService.checkCompliance(uuids, Resource.NONE, "SOME_TYPE"),
                        "Resource cannot be NONE, has to be compliance subject or has compliance profiles");
        Assertions
                .assertThrows(ValidationException.class,
                        () -> complianceExternalService
                                .checkComplianceValidation(uuids, Resource.CERTIFICATE, "SOME_TYPE"),
                        "Resource CERTIFICATE support only types from CertificateType enum");
        Assertions
                .assertThrows(ValidationException.class,
                        () -> complianceService.checkCompliance(uuids, Resource.CERTIFICATE, "SOME_TYPE"),
                        "Resource CERTIFICATE support only types from CertificateType enum");
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> complianceExternalService
                                .checkComplianceValidation(uuids, Resource.CERTIFICATE, CertificateType.X509.getCode()),
                        "No compliance profile found with specified UUID");

        // check resource objects compliance validation
        List<UUID> objectUuids = List.of(UUID.randomUUID());
        UUID objectUuid = objectUuids.getFirst();
        Assertions
                .assertThrows(ValidationException.class,
                        () -> complianceExternalService
                                .checkResourceObjectsComplianceValidation(Resource.NONE, objectUuids),
                        "Resource cannot be NONE, has to be compliance subject or has compliance profiles");
        Assertions
                .assertThrows(ValidationException.class,
                        () -> complianceService.checkResourceObjectCompliance(Resource.NONE, objectUuid),
                        "Resource must be specified");
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> complianceExternalService
                                .checkResourceObjectsComplianceValidation(Resource.RA_PROFILE, objectUuids),
                        "No RA Profile found with specified UUID");
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> complianceExternalService
                                .checkResourceObjectsComplianceValidation(Resource.TOKEN_PROFILE, objectUuids),
                        "No Token Profile found with specified UUID");
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> complianceExternalService
                                .checkResourceObjectsComplianceValidation(Resource.VAULT_PROFILE, objectUuids),
                        "No Vault Profile found with specified UUID");
    }

    @Test
    void checkResourceObjectsComplianceValidationRejectsExistingProfileWithoutComplianceProfile() {
        TokenProfile tokenProfile = saveTokenProfile("Unassociated Token Profile");

        VaultProfile vaultProfile = new VaultProfile();
        vaultProfile.setName("UnassociatedVaultProfile");
        vaultProfile.setVaultInstance(vaultInstanceRepository.findById(vaultInstanceUuid).orElseThrow());
        vaultProfileRepository.save(vaultProfile);

        assertRefusedNamingProfiles(Resource.RA_PROFILE, List.of(unassociatedRaProfileUuid), "TestProfile2");
        assertRefusedNamingProfiles(Resource.TOKEN_PROFILE, List.of(tokenProfile.getUuid()),
                "Unassociated Token Profile");
        assertRefusedNamingProfiles(Resource.VAULT_PROFILE, List.of(vaultProfile.getUuid()),
                "UnassociatedVaultProfile");
    }

    @Test
    void checkResourceObjectsComplianceValidationNamesEverySelectedProfileWithoutComplianceProfile() {
        TokenProfile firstTokenProfile = saveTokenProfile("First Unassociated Token Profile");
        TokenProfile secondTokenProfile = saveTokenProfile("Second Unassociated Token Profile");

        assertRefusedNamingProfiles(Resource.TOKEN_PROFILE,
                List.of(firstTokenProfile.getUuid(), secondTokenProfile.getUuid()), "First Unassociated Token Profile",
                "Second Unassociated Token Profile");
    }

    private void assertRefusedNamingProfiles(Resource resource, List<UUID> objectUuids, String... profileNames) {
        ValidationException exception = Assertions
                .assertThrows(ValidationException.class,
                        () -> complianceExternalService.checkResourceObjectsComplianceValidation(resource, objectUuids),
                        "An existing %s without a compliance profile is not a missing %s"
                                .formatted(resource.getLabel(), resource.getLabel()));
        for (String profileName : profileNames) {
            Assertions
                    .assertTrue(exception.getMessage().contains(profileName),
                            "The refusal names %s: %s".formatted(profileName, exception.getMessage()));
        }
    }

    @Test
    void checkResourceObjectsComplianceValidationAcceptsSelectionWithAnAssociatedProfile() {
        List<UUID> raProfileUuids = List.of(associatedRaProfileUuid, unassociatedRaProfileUuid);
        Assertions
                .assertDoesNotThrow(
                        () -> complianceExternalService
                                .checkResourceObjectsComplianceValidation(Resource.RA_PROFILE, raProfileUuids),
                        "Profiles without a compliance profile are skipped when another selected profile has one");
    }

    private TokenProfile saveTokenProfile(String name) {
        TokenInstanceReference token = new TokenInstanceReference();
        token.setStatus(TokenInstanceStatus.UNKNOWN);
        token.setName("Token");
        token.setAuthor("John Doe");
        token.setCreated(OffsetDateTime.now());
        token.setUpdated(OffsetDateTime.now());
        tokenRepository.save(token);

        TokenProfile tokenProfile = new TokenProfile();
        tokenProfile.setName(name);
        tokenProfile.setTokenInstanceReferenceUuid(token.getUuid());
        tokenProfile.setAuthor("John Doe");
        tokenProfile.setCreated(OffsetDateTime.now());
        tokenProfile.setUpdated(OffsetDateTime.now());
        return tokenProfileRepository.save(tokenProfile);
    }

    private Certificate uploadCvcWithStaleResult(UUID raProfileUuid) throws Exception {
        var content = Base64.getEncoder().encodeToString(CvcFixtures.read("cvca.cvc-der"));
        certificateUploadedEventHandler
                .handleEvent(CertificateUploadedEventHandler
                        .constructEventMessage(
                                CertificateUploadEventMessageData.builder().certificateContent(content).build()));
        Certificate certificate = certificateRepository
                .findByFingerprint(CertificateUtil.getThumbprint(CvcFixtures.read("cvca.cvc-der")))
                .orElseThrow();
        certificate.setRaProfileUuid(raProfileUuid);
        certificate.setComplianceStatus(ComplianceStatus.NOK);
        certificate.setComplianceResult(staleComplianceResult());
        return certificateRepository.save(certificate);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private UUID createInternalRule(FilterField field, Object value) throws Exception {
        var condition = new ConditionItemRequestDto();
        condition.setFieldSource(FilterFieldSource.PROPERTY);
        condition.setFieldIdentifier(field.name());
        condition.setOperator(FilterConditionOperator.CONTAINS);
        condition.setValue(value);
        var request = new ComplianceInternalRuleRequestDto();
        request.setName("Internal rule on " + field.name());
        request.setResource(Resource.CERTIFICATE);
        request.setConditionItems(List.of(condition));
        return complianceProfileService.createComplianceInternalRule(request).getUuid();
    }

    private void associateInternalRule(ComplianceProfile profile, UUID internalRuleUuid) {
        var association = new ComplianceProfileRule();
        association.setComplianceProfile(profile);
        association.setComplianceProfileUuid(profile.getUuid());
        association.setResource(Resource.CERTIFICATE);
        association.setInternalRuleUuid(internalRuleUuid);
        complianceProfileRuleRepository.save(association);
    }

    private void assertOnlyFailure(Certificate certificate, UUID failedRule) throws Exception {
        var result = complianceService.getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid());
        assertThat(result.getStatus()).isEqualTo(ComplianceStatus.NOK);
        assertThat(result.getFailedRules()).extracting(ComplianceCheckRuleDto::getUuid).containsExactly(failedRule);
    }

    private void assertCompliantWithoutFailures(Certificate certificate) throws Exception {
        var checked = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        assertThat(checked.getComplianceStatus()).isEqualTo(ComplianceStatus.OK);
        assertThat(checked.getComplianceResult().getStatus()).isEqualTo(ComplianceStatus.OK);
        assertThat(checked.getComplianceProfileFailures()).isNull();
        var result = complianceService.getComplianceCheckResult(Resource.CERTIFICATE, certificate.getUuid());
        assertThat(result.getFailedRules()).isEmpty();
    }

    private static void verifyBothLengths(String endpoint) {
        WireMock
                .verify(2,
                        WireMock
                                .postRequestedFor(WireMock.urlPathEqualTo(endpoint))
                                .withRequestBody(WireMock.matchingJsonPath("$.rules.length()", WireMock.equalTo("1"))));
        for (int length : List.of(2048, 4096)) {
            WireMock
                    .verify(1,
                            WireMock
                                    .postRequestedFor(WireMock.urlPathEqualTo(endpoint))
                                    .withRequestBody(WireMock
                                            .matchingJsonPath("$.rules[0].attributes[0].content[0].data",
                                                    WireMock.equalTo(Integer.toString(length)))));
        }
    }

    private static void assertFailedKeyLength(ComplianceCheckResultDto result, int requiredLength) {
        assertThat(result.getStatus()).isEqualTo(ComplianceStatus.NOK);
        assertThat(result.getFailedRules()).singleElement().satisfies(rule -> {
            assertThat(rule.getName()).isEqualTo("cus_key_length");
            assertThat(rule.getStatus()).isEqualTo(ComplianceRuleStatus.NOK);
            assertThat(rule.getAttributes())
                    .singleElement()
                    .isInstanceOfSatisfying(ResponseAttributeV2.class,
                            attribute -> assertThat(attribute.getContent().getFirst().getData())
                                    .isEqualTo(requiredLength));
        });
    }

    private ComplianceProfile associateProviderGroup(String kind) {
        boolean v1 = KIND_V1.equals(kind);
        var profile = profileSeeder.associateWithRaProfile(UUID.randomUUID(), unassociatedRaProfileUuid);
        var group = new ComplianceProfileRule();
        group.setComplianceProfileUuid(profile.getUuid());
        group.setResource(Resource.CERTIFICATE);
        group.setConnectorUuid((v1 ? connectorV1 : connectorV2).getUuid());
        group.setKind(kind);
        group.setComplianceGroupUuid(v1 ? complianceV1GroupUuid : complianceV2Group2Uuid);
        complianceProfileRuleRepository.save(group);
        return profile;
    }

    private ComplianceProfile associateKeyLengthProfile(long id, String kind, int length) {
        var profile = profileSeeder.associateWithRaProfile(new UUID(0, id), unassociatedRaProfileUuid);
        associateKeyLengthRule(profile, kind, length);
        return profile;
    }

    private void replaceKeyLengthAndRecheck(ComplianceProfile profile, int length) {
        var previous = complianceProfileRuleRepository
                .findByComplianceProfileUuidAndConnectorUuidAndKindAndComplianceRuleUuid(profile.getUuid(),
                        connectorV2.getUuid(), KIND_V2, complianceV2RuleUuid)
                .orElseThrow();
        complianceProfileRuleRepository.delete(previous);
        associateKeyLengthRule(profile, KIND_V2, length);
        complianceService.checkCompliance(List.of(profile.getSecuredUuid()), Resource.CERTIFICATE, null);
    }

    private void associateKeyLengthRule(ComplianceProfile profile, String kind, int length) {
        var connector = KIND_V1.equals(kind) ? connectorV1 : connectorV2;
        profileSeeder.addKeyLengthRule(profile, connector.getUuid(), kind, complianceV2RuleUuid, length);
    }

    private String stubKeyLengthProvider(String kind) {
        boolean v1 = KIND_V1.equals(kind);
        providerMock.stubKeyLengthRule(kind, v1, complianceV2RuleUuid);
        return (v1 ? "/v1" : "/v2") + "/complianceProvider/" + kind + "/compliance";
    }

    private void addPrivateKeyItem(UUID keyUuid) {
        CryptographicKeyItem privateKey = aKeyItem()
                .withName("CertificatePrivateKey")
                .withType(KeyType.PRIVATE_KEY)
                .withState(KeyState.ACTIVE)
                .build();
        privateKey.setKeyUuid(keyUuid);
        cryptographicKeyItemRepository.save(privateKey);
    }

    private void associateX509ProviderRule(ComplianceProfile profile) {
        var rule = new ComplianceProfileRule();
        rule.setComplianceProfile(profile);
        rule.setComplianceProfileUuid(profile.getUuid());
        rule.setResource(Resource.CERTIFICATE);
        rule.setType(CertificateType.X509.name());
        rule.setConnectorUuid(connectorV2.getUuid());
        rule.setKind(KIND_V2);
        rule.setComplianceRuleUuid(complianceV2RuleUuid);
        complianceProfileRuleRepository.save(rule);
    }

    private void stubV2ComplianceCheck(String ruleStatus) {
        WireMock
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/v2/complianceProvider/%s/compliance".formatted(KIND_V2)))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody("""
                                        {
                                          "rules": [
                                            {
                                              "uuid": "%s",
                                              "name": "Rule1",
                                              "status": "%s"
                                            }
                                          ]
                                        }
                                        """.formatted(complianceV2RuleUuid, ruleStatus))));
    }

    private void stubV1GroupOfAnX509AndACvcRule(UUID cvcMemberUuid) {
        WireMock
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/v1/complianceProvider/%s/rules".formatted(KIND_V1)))
                        .willReturn(WireMock
                                .aResponse()
                                .withHeader("Content-Type", "application/json")
                                .withBody("""
                                        [
                                          {
                                            "uuid": "%s",
                                            "name": "X509-member",
                                            "description": "Description",
                                            "groupUuid": "%s",
                                            "certificateType": "X.509",
                                            "attributes": []
                                          },
                                          {
                                            "uuid": "%s",
                                            "name": "Cvc-member",
                                            "description": "Description",
                                            "groupUuid": "%s",
                                            "certificateType": "CVC",
                                            "attributes": []
                                          }
                                        ]
                                        """
                                        .formatted(complianceV1Rule2Uuid, complianceV1GroupUuid, cvcMemberUuid,
                                                complianceV1GroupUuid))));
        WireMock
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/v1/complianceProvider/%s/compliance".formatted(KIND_V1)))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody("""
                                        {
                                          "status": "ok",
                                          "rules": []
                                        }
                                        """)));
    }

    private ComplianceResultDto createStoredFailureOfProviderRule(UUID ruleUuid) {
        var provider = new ComplianceResultProviderRulesDto();
        provider.setConnectorUuid(connectorV2.getUuid());
        provider.setKind(KIND_V2);
        provider.setNotCompliant(new HashSet<>(List.of(ruleUuid)));
        provider.setNotApplicable(new HashSet<>());
        provider.setNotAvailable(new HashSet<>());
        var result = new ComplianceResultDto();
        result.setStatus(ComplianceStatus.NOK);
        result.setTimestamp(OffsetDateTime.now());
        result.setProviderRules(List.of(provider));
        return result;
    }

    private ComplianceResultDto createStoredResultWithUnavailableGroup(UUID groupUuid) {
        var provider = new ComplianceResultProviderRulesDto();
        provider.setConnectorUuid(connectorV1.getUuid());
        provider.setKind(KIND_V1);
        provider.setNotCompliant(new HashSet<>());
        provider.setNotApplicable(new HashSet<>());
        provider.setNotAvailable(new HashSet<>(List.of(groupUuid)));
        var result = new ComplianceResultDto();
        result.setStatus(ComplianceStatus.NOK);
        result.setTimestamp(OffsetDateTime.now());
        result.setProviderRules(List.of(provider));
        return result;
    }

    private static ComplianceResultDto createStoredFailureOfInternalRule(UUID internalRuleUuid) {
        var internal = new ComplianceResultRulesDto();
        internal.setNotCompliant(new HashSet<>(List.of(internalRuleUuid)));
        internal.setNotApplicable(new HashSet<>());
        internal.setNotAvailable(new HashSet<>());
        var result = new ComplianceResultDto();
        result.setStatus(ComplianceStatus.NOK);
        result.setTimestamp(OffsetDateTime.now());
        result.setInternalRules(internal);
        return result;
    }
}

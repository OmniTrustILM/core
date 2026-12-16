package com.otilm.core.integration.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotSupportedException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.client.connector.v2.ConnectorInterface;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.client.cryptography.key.EditKeyItemDto;
import com.otilm.api.model.client.cryptography.operations.CipherDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.CipherRequestData;
import com.otilm.api.model.client.cryptography.operations.DecryptDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.EncryptDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.RandomDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.RandomDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.SignDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.SignDataResponseDto;
import com.otilm.api.model.client.cryptography.operations.SignatureRequestData;
import com.otilm.api.model.client.cryptography.operations.VerifyDataRequestDto;
import com.otilm.api.model.client.cryptography.operations.VerifyDataResponseDto;
import com.otilm.api.model.client.cryptography.tokenprofile.EditTokenProfileRequestDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.content.data.ProtectionLevel;
import com.otilm.api.model.common.attribute.common.properties.MetadataAttributeProperties;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.MetadataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.common.enums.cryptography.DigestAlgorithm;
import com.otilm.api.model.common.enums.cryptography.EncryptionAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyFormat;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.common.enums.cryptography.RsaSignatureScheme;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.common.enums.cryptography.SignatureInputMode;
import com.otilm.api.model.connector.cryptography.enums.TokenInstanceStatus;
import com.otilm.api.model.connector.cryptography.v2.operations.EncryptionAlgorithmAttribute;
import com.otilm.api.model.connector.cryptography.v2.operations.SignatureAlgorithmAttribute;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.cryptography.key.KeyEvent;
import com.otilm.api.model.core.cryptography.key.KeyEventStatus;
import com.otilm.api.model.core.cryptography.key.KeyState;
import com.otilm.api.model.core.cryptography.key.KeyUsage;
import com.otilm.core.attribute.RsaSignatureAttributes;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContent;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.type.cvc.CvcCodec;
import com.otilm.core.certificate.type.cvc.CvcCrypto;
import com.otilm.core.certificate.type.cvc.CvcPublicKey;
import com.otilm.core.certificate.type.cvc.CvcRequest;
import com.otilm.core.certificate.type.cvc.CvcRequestBuilder;
import com.otilm.core.certificate.type.cvc.CvcSignatureAlgorithm;
import com.otilm.core.certificate.type.cvc.CvcSigningKey;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.ConnectorInterfaceEntity;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyEventHistory;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.TokenInstanceReference;
import com.otilm.core.dao.entity.TokenProfile;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.CryptographicKeyEventHistoryRepository;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.dao.repository.CryptographicKeyRepository;
import com.otilm.core.dao.repository.TokenInstanceReferenceRepository;
import com.otilm.core.dao.repository.TokenProfileRepository;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.service.CryptographicKeyExternalService;
import com.otilm.core.service.CryptographicOperationExternalService;
import com.otilm.core.service.CryptographicOperationInternalService;
import com.otilm.core.service.handler.key.KeyOperationCache;
import com.otilm.core.service.v2.ConnectorExternalService;
import com.otilm.core.service.writer.TokenInstanceReferenceWriter;
import com.otilm.core.service.writer.TokenProfileWriter;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.PkiFixtures;
import com.otilm.core.util.SqlCapture;
import com.otilm.core.util.builders.DataAttributeV3Builder;
import com.otilm.core.util.mocks.ConnectorMockFactory;
import com.otilm.core.util.mocks.CryptographyProviderV2ConnectorMock;
import com.otilm.core.util.seeders.CryptographicKeySeeder;
import com.otilm.core.util.seeders.CryptographicKeySeeder.KeyItemSpec;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.security.auth.x500.X500Principal;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

@SpringBootTest
class CryptographicOperationServiceV2ITest extends BaseSpringBootTest {

    private static final String DATA = Base64.getEncoder().encodeToString(new byte[]{1, 2, 3});
    private static final String SIGNATURE = Base64.getEncoder().encodeToString(new byte[]{9, 9});
    private static final EncryptionAlgorithm CIPHER_ALGORITHM = EncryptionAlgorithm.RSA_OAEP_SHA256;

    @Autowired
    private CryptographicOperationExternalService operationService;
    @Autowired
    private CryptographicOperationInternalService internalOperationService;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private ConnectorInterfaceRepository connectorInterfaceRepository;
    @Autowired
    private TokenInstanceReferenceRepository tokenInstanceReferenceRepository;
    @Autowired
    private TokenProfileRepository tokenProfileRepository;
    @Autowired
    private CryptographicKeyRepository cryptographicKeyRepository;
    @Autowired
    private CryptographicKeyItemRepository cryptographicKeyItemRepository;
    @Autowired
    private CryptographicKeyEventHistoryRepository eventHistoryRepository;
    @Autowired
    private AttributeEngine attributeEngine;
    @Autowired
    private TokenInstanceReferenceWriter tokenInstanceReferenceWriter;
    @Autowired
    private TokenProfileWriter tokenProfileWriter;
    @Autowired
    private ConnectorMockFactory connectorMockFactory;
    @Autowired
    private CryptographicKeyExternalService cryptographicKeyService;
    @Autowired
    private ConnectorExternalService connectorService;
    @Autowired
    private KeyOperationCache keyOperationCache;
    @Autowired
    private CryptographicKeySeeder cryptographicKeySeeder;

    private CryptographyProviderV2ConnectorMock connectorMock;
    private Connector connector;
    private ConnectorInterfaceEntity cryptographyInterface;
    private TokenInstanceReference token;
    private TokenProfile profile;
    private CryptographicKey key;
    private CryptographicKeyItem privateKey;
    private UUID tokenSlotUuid;
    private UUID profilePolicyUuid;

    @BeforeEach
    void persistV2KeyWithScopeAttributes() throws Exception {
        connectorMock = connectorMockFactory.startCryptographyProviderV2();
        connector = persistV2Connector(connectorMock.getUrl());
        cryptographyInterface = persistCryptographyInterface(connector);
        token = persistToken(cryptographyInterface, "v2-operations-token");
        profile = persistProfile(List.of(KeyUsage.SIGN, KeyUsage.VERIFY, KeyUsage.ENCRYPT, KeyUsage.DECRYPT));
        key = persistKey();
        privateKey = persistKeyItem(KeyType.PRIVATE_KEY, "hsm-key-17");
        tokenSlotUuid = persistAttribute(Resource.TOKEN, token.getUuid(), "token-slot", "slot-7");
        profilePolicyUuid = persistAttribute(Resource.TOKEN_PROFILE, profile.getUuid(), "profile-policy", "signing");
    }

    @AfterEach
    void tearDown() {
        connectorMock.stop();
    }

    @Test
    void signData_sendsScopedSynchronousRequest_andRecordsSuccess() throws Exception {
        // given
        connectorMock
                .stubOperationAttributes("sign", signSchema())
                .stubOperation("sign", "{\"signatures\":[{\"identifier\":\"0\",\"data\":\"" + SIGNATURE + "\"}]}");
        String expectedRequest = "{\"tokenAttributes\":[{\"name\":\"token-slot\",\"content\":[{\"data\":\"slot-7\"}]}],"
                + "\"tokenProfileAttributes\":[{\"name\":\"profile-policy\",\"content\":[{\"data\":\"signing\"}]}],"
                + "\"keyMeta\":[{\"name\":\"provider-handle\"}],\"executionMode\":\"synchronous\","
                + "\"signatureAttributes\":[{\"name\":\"signatureAlgorithm\",\"content\":[{\"data\":\"SHA256withRSA\"}]}],"
                + "\"data\":[{\"identifier\":\"0\",\"data\":\"" + DATA + "\"}]}";

        // when
        SignDataResponseDto response = operationService
                .signData(token.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(), privateKey.getUuid(),
                        signRequest());

        // then
        assertEquals(SIGNATURE, response.getSignatures().get(0).getData());
        assertNull(response.getSignatures().get(0).getIdentifier());
        connectorMock.verifyOperationRequestContaining("sign", expectedRequest);
        assertEquals(KeyEventStatus.SUCCESS, onlyEvent(KeyEvent.SIGN).getStatus());
    }

    @Test
    void signData_failsClearly_whenConnectorAnswersAsynchronously() throws Exception {
        // given
        connectorMock
                .stubOperationAttributes("sign", signSchema())
                .stubOperationAccepted("sign", "{\"operationMeta\":[{\"name\":\"tracking\"}]}");

        // when
        Executable sign = () -> operationService
                .signData(token.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(), privateKey.getUuid(),
                        signRequest());

        // then
        assertThrows(ConnectorException.class, sign);
        assertEquals(KeyEventStatus.FAILED, onlyEvent(KeyEvent.SIGN).getStatus());
    }

    @Test
    void signData_propagatesConnectorError_andRecordsFailure() throws Exception {
        // given
        connectorMock.stubOperationAttributes("sign", signSchema()).stubOperationError("sign");

        // when
        Executable sign = () -> operationService
                .signData(token.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(), privateKey.getUuid(),
                        signRequest());

        // then
        assertThrows(ConnectorException.class, sign);
        assertEquals(KeyEventStatus.FAILED, onlyEvent(KeyEvent.SIGN).getStatus());
    }

    @Test
    void signData_rejectsUnknownAttribute_withoutCallingSign() throws Exception {
        // given
        connectorMock
                .stubOperationAttributes("sign", signSchema(dataAttributeJson("digest", true)))
                .stubOperation("sign", "{}");
        SignDataRequestDto request = signRequest();
        RequestAttributeV3 wrong = new RequestAttributeV3(UUID.randomUUID(), "not-digest", AttributeContentType.STRING,
                List.of(new StringAttributeContentV3("x")));
        request.setSignatureAttributes(List.of(wrong));

        // when
        Executable sign = () -> operationService
                .signData(token.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(), privateKey.getUuid(),
                        request);

        // then
        assertThrows(ValidationException.class, sign);
        connectorMock.verifyNoOperationRequest("sign");
    }

    @Test
    void signData_rejectsMismatchedTokenProfilePath() throws Exception {
        // given
        TokenProfile otherProfile = persistProfile(List.of(KeyUsage.SIGN));

        // when
        Executable sign = () -> operationService
                .signData(token.getSecuredParentUuid(), otherProfile.getSecuredUuid(), key.getUuid(),
                        privateKey.getUuid(), signRequest());

        // then
        assertThrows(ValidationException.class, sign);
        connectorMock.verifyNoOperationRequest("sign");
    }

    @Test
    void signData_rejectsMismatchedTokenPath() throws Exception {
        // given
        TokenInstanceReference otherToken = persistToken(cryptographyInterface, "other-v2-operations-token");

        // when
        Executable sign = () -> operationService
                .signData(otherToken.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(),
                        privateKey.getUuid(), signRequest());

        // then
        assertThrows(ValidationException.class, sign);
        connectorMock.verifyNoOperationRequest("sign");
    }

    @Test
    void putsDataDigestOnTheWire_whenModeIsDataDigest() throws Exception {
        // given
        var dataDigestMode = SignatureInputMode.DATA_DIGEST;
        var expectedWireValue = "dataDigest";
        advertiseDataDigestSigning();
        stubSignResponse();

        // when
        internalOperationService
                .signDataWithoutEventHistory(token.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(),
                        privateKey.getUuid(), signRequest(), dataDigestMode);

        // then
        JsonNode sent = connectorMock.operationRequestBodies("sign").get(0);
        assertThat(sent.get("signatureInputMode").asText()).isEqualTo(expectedWireValue);
    }

    @Test
    void omitsTheMode_whenModeIsData() throws Exception {
        // given
        advertiseDataDigestSigning();
        stubSignResponse();

        // when
        internalOperationService
                .signDataWithoutEventHistory(token.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(),
                        privateKey.getUuid(), signRequest());

        // then
        JsonNode sent = connectorMock.operationRequestBodies("sign").get(0);
        assertThat(sent.has("signatureInputMode")).isFalse();
    }

    @Test
    void pairsDataWithSignaturesByPosition_whenVerifying() throws Exception {
        // given
        connectorMock
                .stubOperationAttributes("verify", signSchema())
                .stubOperation("verify", "{\"verifications\":[{\"identifier\":\"0\",\"result\":true}]}");
        VerifyDataRequestDto request = new VerifyDataRequestDto();
        request.setSignatureAttributes(sha256WithRsa());
        request.setData(List.of(signatureData(DATA)));
        request.setSignatures(List.of(signatureData(SIGNATURE)));
        String expectedAlgorithmSelection = "{\"signatureAttributes\":[{\"name\":\"signatureAlgorithm\","
                + "\"content\":[{\"data\":\"SHA256withRSA\"}]}]}";

        CryptographicKeyItem publicKey = persistKeyItem(KeyType.PUBLIC_KEY, "hsm-key-17-pub");

        // when
        VerifyDataResponseDto response = operationService
                .verifyData(token.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(), publicKey.getUuid(),
                        request);

        // then
        assertThat(response.getVerifications().get(0).isResult()).isTrue();
        connectorMock
                .verifyOperationRequestContaining("verify",
                        "{\"data\":[{\"identifier\":\"0\"}],\"signatures\":[{\"identifier\":\"0\"}]}");
        connectorMock.verifyOperationRequestContaining("verify", expectedAlgorithmSelection);
    }

    @Test
    void returnsTheConnectorPayload_whenEncryptionSucceeds() throws Exception {
        // given
        connectorMock
                .stubOperationAttributes("encrypt", cipherSchema())
                .stubOperation("encrypt",
                        "{\"encryptedData\":[{\"identifier\":\"0\",\"data\":\"" + SIGNATURE + "\"}]}");
        CryptographicKeyItem publicKey = persistKeyItem(KeyType.PUBLIC_KEY, "hsm-key-17-pub");

        // when
        EncryptDataResponseDto encrypted = operationService
                .encryptData(token.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(), publicKey.getUuid(),
                        cipherRequest());

        // then
        assertThat(encrypted.getEncryptedData().get(0).getData()).isEqualTo(SIGNATURE);
        connectorMock.verifyOperationRequestContaining("encrypt", cipherAlgorithmSelection());
        assertThat(onlyEvent(KeyEvent.ENCRYPT).getStatus()).isEqualTo(KeyEventStatus.SUCCESS);
    }

    @Test
    void refusesVerification_whenTheKeyItemIsAPrivateKey() {
        // given
        VerifyDataRequestDto request = new VerifyDataRequestDto();
        request.setSignatureAttributes(sha256WithRsa());
        request.setData(List.of(signatureData(DATA)));
        request.setSignatures(List.of(signatureData(SIGNATURE)));

        // when
        ThrowingCallable verify = () -> operationService
                .verifyData(token.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(), privateKey.getUuid(),
                        request);

        // then
        assertThatThrownBy(verify)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("' is a private key. Verification needs a public key.");
        connectorMock.verifyNoOperationRequest("verify");
    }

    @Test
    void refusesEncryption_whenTheKeyItemIsAPrivateKey() {
        // given
        CipherDataRequestDto request = cipherRequest();

        // when
        ThrowingCallable encrypt = () -> operationService
                .encryptData(token.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(),
                        privateKey.getUuid(), request);

        // then
        assertThatThrownBy(encrypt)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("' is a private key. Encryption needs a public key.");
        connectorMock.verifyNoOperationRequest("encrypt");
    }

    @Test
    void decryptData_returnsConnectorPayload_andRecordsSuccess() throws Exception {
        // given
        connectorMock
                .stubOperationAttributes("decrypt", cipherSchema())
                .stubOperation("decrypt", "{\"decryptedData\":[{\"identifier\":\"0\",\"data\":\"" + DATA + "\"}]}");

        // when
        DecryptDataResponseDto decrypted = operationService
                .decryptData(token.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(),
                        privateKey.getUuid(), cipherRequest());

        // then
        assertEquals(DATA, decrypted.getDecryptedData().get(0).getData());
        connectorMock.verifyOperationRequestContaining("decrypt", cipherAlgorithmSelection());
        assertEquals(KeyEventStatus.SUCCESS, onlyEvent(KeyEvent.DECRYPT).getStatus());
    }

    private static CipherDataRequestDto cipherRequest() {
        CipherDataRequestDto request = new CipherDataRequestDto();
        request.setCipherAttributes(List.of(EncryptionAlgorithmAttribute.request(CIPHER_ALGORITHM)));
        CipherRequestData item = new CipherRequestData();
        item.setData(DATA);
        request.setCipherData(List.of(item));
        return request;
    }

    private static String cipherSchema() throws Exception {
        BaseAttribute algorithmDefinition = EncryptionAlgorithmAttribute.definition(List.of(CIPHER_ALGORITHM));
        return ObjectMapperFactory.wire().writeValueAsString(List.of(algorithmDefinition));
    }

    private static String cipherAlgorithmSelection() throws Exception {
        List<RequestAttribute> selection = List.of(EncryptionAlgorithmAttribute.request(CIPHER_ALGORITHM));
        String selectionJson = ObjectMapperFactory.wire().writeValueAsString(selection);
        return "{\"cipherAttributes\":" + selectionJson + "}";
    }

    @Test
    void listSignAttributes_asksCoresFieldsForTheSignatureAlgorithm_andSendsKeyMeta() throws Exception {
        // given
        UUID attributeUuid = UUID.randomUUID();
        connectorMock.stubOperationAttributes("sign", signSchema(dataAttributeJson(attributeUuid, "digest", false)));

        // when
        List<BaseAttribute> schema = operationService
                .listSignAttributes(token.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(),
                        privateKey.getUuid());

        // then
        assertEquals(
                List
                        .of(RsaSignatureAttributes.ATTRIBUTE_DATA_RSA_SIG_SCHEME,
                                RsaSignatureAttributes.ATTRIBUTE_DATA_SIG_DIGEST, "digest"),
                schema.stream().map(BaseAttribute::getName).toList());
        connectorMock
                .verifyOperationRequestContaining("sign/attributes", "{\"keyMeta\":[{\"name\":\"provider-handle\"}]}");
    }

    @Test
    void listSignatureAttributes_deprecated_rejectsV2Key() {
        // when
        Executable list = () -> operationService
                .listSignatureAttributes(token.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(),
                        privateKey.getUuid(), KeyAlgorithm.RSA);

        // then
        assertThrows(NotSupportedException.class, list);
    }

    @Test
    void generateCsr_signsWithV2Key_underTheSelectedAlgorithm() throws Exception {
        // given
        KeyPair keyPair = rsaKeyPair();
        persistPublicKeyItem(keyPair.getPublic());
        X500Principal subject = new X500Principal("CN=v2-csr");
        PKCS10CertificationRequest expected = new JcaPKCS10CertificationRequestBuilder(
                X500Name.getInstance(subject.getEncoded()), keyPair.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate()));
        String signedInfo = Base64
                .getEncoder()
                .encodeToString(expected.toASN1Structure().getCertificationRequestInfo().getEncoded());
        connectorMock
                .stubOperationAttributes("sign", signSchema())
                .stubOperation("sign", signatureResponse(expected.getSignature()));

        // when
        String csr = internalOperationService
                .generateCsr(key.getUuid(), profile.getUuid(), subject, null, sha256WithRsa(), null, null, null);

        // then
        PKCS10CertificationRequest generated = new PKCS10CertificationRequest(Base64.getDecoder().decode(csr));
        assertEquals("1.2.840.113549.1.1.11", generated.getSignatureAlgorithm().getAlgorithm().getId());
        assertArrayEquals(expected.getEncoded(), generated.getEncoded());
        connectorMock
                .verifyOperationRequestContaining("sign",
                        "{\"keyMeta\":[{\"name\":\"provider-handle\",\"content\":[{\"data\":\"hsm-key-17\"}]}],"
                                + "\"signatureAttributes\":[{\"name\":\"signatureAlgorithm\","
                                + "\"content\":[{\"data\":\"SHA256withRSA\"}]}]," + "\"data\":[{\"data\":\""
                                + signedInfo + "\"}]}");
        connectorMock.verifyNoOperationRequest("verify");
    }

    @Test
    void generateCsr_refusesSignatureThatDoesNotVerifyAgainstThePublicKey() throws Exception {
        // given
        persistPublicKeyItem(rsaKeyPair().getPublic());
        connectorMock
                .stubOperationAttributes("sign", signSchema())
                .stubOperation("sign", signatureResponse(new byte[]{9, 9}));
        X500Principal subject = new X500Principal("CN=v2-csr");
        List<RequestAttribute> attributes = sha256WithRsa();

        // when
        Executable generateCsr = () -> internalOperationService
                .generateCsr(key.getUuid(), profile.getUuid(), subject, null, attributes, null, null, null);

        // then
        assertThrows(ValidationException.class, generateCsr);
    }

    @Test
    void generateCsr_refusesAlgorithmTheKeyCannotSignWith_beforeSigning() throws Exception {
        // given
        persistPublicKeyItem(rsaKeyPair().getPublic());
        connectorMock.stubOperationAttributes("sign", signSchema());
        X500Principal subject = new X500Principal("CN=v2-csr");
        List<RequestAttribute> attributes = List
                .of(SignatureAlgorithmAttribute.request(SignatureAlgorithm.SHA256_WITH_ECDSA));

        // when
        Executable generateCsr = () -> internalOperationService
                .generateCsr(key.getUuid(), profile.getUuid(), subject, null, attributes, null, null, null);

        // then
        assertThrows(ValidationException.class, generateCsr);
        connectorMock.verifyNoOperationRequest("sign");
    }

    @Test
    void generateCsr_refusesV2KeyWithoutSignUsage_beforeSigning() throws Exception {
        // given
        KeyPair keyPair = rsaKeyPair();
        persistPublicKeyItem(keyPair.getPublic());
        privateKey.setUsage(List.of(KeyUsage.DECRYPT));
        cryptographicKeyItemRepository.save(privateKey);
        connectorMock
                .stubOperationAttributes("sign", signSchema())
                .stubOperation("sign", signatureResponse(new byte[]{9, 9}));
        X500Principal subject = new X500Principal("CN=v2-csr");
        List<RequestAttribute> attributes = sha256WithRsa();

        // when
        Executable generateCsr = () -> internalOperationService
                .generateCsr(key.getUuid(), profile.getUuid(), subject, null, attributes, null, null, null);

        // then
        assertThrows(ValidationException.class, generateCsr);
        connectorMock.verifyNoOperationRequest("sign");
    }

    @Test
    void refusesCertificateRequest_whenTheKeyHoldsItsPrivateKeyAlone() {
        // given — the key holds only its private item
        X500Principal subject = new X500Principal("CN=v2-csr");
        List<RequestAttribute> attributes = sha256WithRsa();

        // when
        ThrowingCallable generateCsr = () -> internalOperationService
                .generateCsr(key.getUuid(), profile.getUuid(), subject, null, attributes, null, null, null);

        // then
        assertThatThrownBy(generateCsr)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("holds no public key to put in a certificate request.");
        connectorMock.verifyNoOperationRequest("sign");
    }

    @Test
    void refusesCertificateRequest_whenTheKeyHoldsItsPublicKeyAlone() throws Exception {
        // given
        cryptographicKeyItemRepository.delete(privateKey);
        persistPublicKeyItem(rsaKeyPair().getPublic());
        X500Principal subject = new X500Principal("CN=v2-csr");
        List<RequestAttribute> attributes = sha256WithRsa();

        // when
        ThrowingCallable generateCsr = () -> internalOperationService
                .generateCsr(key.getUuid(), profile.getUuid(), subject, null, attributes, null, null, null);

        // then
        assertThatThrownBy(generateCsr)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("holds no private key to sign a certificate request.");
        connectorMock.verifyNoOperationRequest("sign");
    }

    @Test
    void generateCsr_refusesKeyWhosePublicKeyIsNotHeld() {
        // given
        persistKeyItem(KeyType.PUBLIC_KEY, "hsm-key-17-pub");
        X500Principal subject = new X500Principal("CN=v2-csr");
        List<RequestAttribute> attributes = sha256WithRsa();

        // when
        Executable generateCsr = () -> internalOperationService
                .generateCsr(key.getUuid(), profile.getUuid(), subject, null, attributes, null, null, null);

        // then
        assertThrows(ValidationException.class, generateCsr);
        connectorMock.verifyNoOperationRequest("sign");
    }

    @Test
    void randomData_sendsTokenProfileScope_andReturnsBase64() throws Exception {
        // given
        String randomBytes = Base64.getEncoder().encodeToString(new byte[]{4, 4, 4, 4});
        connectorMock
                .stubOperationAttributes("random", "[]")
                .stubOperation("random", "{\"data\":\"" + randomBytes + "\"}");
        RandomDataRequestDto request = new RandomDataRequestDto();
        request.setLength(4);
        request.setAttributes(List.of());

        // when
        RandomDataResponseDto response = operationService
                .randomData(token.getSecuredParentUuid(), profile.getSecuredUuid(), request);

        // then
        assertEquals(randomBytes, response.getData());
        connectorMock
                .verifyOperationRequestContaining("random",
                        "{\"tokenAttributes\":[{\"name\":\"token-slot\"}],"
                                + "\"tokenProfileAttributes\":[{\"name\":\"profile-policy\"}],"
                                + "\"length\":4,\"operationAttributes\":[]}");
    }

    @Test
    void randomData_rejectsTokenOnlyForm_forV2Token() {
        // given
        RandomDataRequestDto request = new RandomDataRequestDto();
        request.setLength(4);
        request.setAttributes(List.of());

        // when
        Executable generate = () -> operationService.randomData(token.getSecuredUuid(), request);

        // then
        NotSupportedException failure = assertThrows(NotSupportedException.class, generate);
        assertEquals("Random-data generation on a cryptography provider v2 token requires a token profile; use the "
                + "token-profile form of this endpoint.", failure.getMessage());
        connectorMock.verifyNoOperationRequest("random");
    }

    // ── EncryptData ───────────────────────────────────────────────────────────

    @Nested
    class EncryptData {

        private CryptographicKeyItem publicKey;

        @BeforeEach
        void persistThePublicKeyItem() {
            publicKey = persistKeyItem(KeyType.PUBLIC_KEY, "hsm-key-17-pub");
        }

        @Test
        void refusesTheKey_whenItMovesToAnotherProfileBehindTheCache() throws Exception {
            // given
            connectorMock
                    .stubOperationAttributes("encrypt", cipherSchema())
                    .stubOperation("encrypt",
                            "{\"encryptedData\":[{\"identifier\":\"0\",\"data\":\"" + SIGNATURE + "\"}]}");
            encryptInTheOriginalProfile();
            moveKeyToAnotherProfileBehindTheCache();

            // when
            ThrowingCallable encrypt = this::encryptInTheOriginalProfile;

            // then
            assertThatThrownBy(encrypt)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("Key token or token profile association changed during the operation.");
            connectorMock.verifyOperationRequestsContaining("encrypt", 1, cipherAlgorithmSelection());
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private EncryptDataResponseDto encryptInTheOriginalProfile() throws Exception {
            return operationService
                    .encryptData(token.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(),
                            publicKey.getUuid(), cipherRequest());
        }
    }

    // ── SignDataWithoutEventHistory ───────────────────────────────────────────

    @Nested
    class SignDataWithoutEventHistory {

        @Test
        void reachesV2Connector_withoutHistory() throws Exception {
            // given
            stubSigning();

            // when
            SignDataResponseDto response = signWithoutEventHistory();

            // then
            assertThat(response.getSignatures().get(0).getData()).isEqualTo(SIGNATURE);
            assertThat(eventHistoryRepository.findAll()).isEmpty();
        }

        @Test
        void servesAWarmSignature_withoutDatabaseOrSchemaCall() throws Exception {
            // given
            stubSigning();
            signWithoutEventHistory();

            // when
            SqlCapture.Captured<SignDataResponseDto> warm = SqlCapture.during(this::signWithoutEventHistory);

            // then
            assertThat(warm.result().getSignatures().get(0).getData()).isEqualTo(SIGNATURE);
            assertThat(warm.statements()).isEmpty();
            connectorMock.verifyOperationAttributesRequests("sign", 1);
            connectorMock
                    .verifyOperationRequestsContaining("sign", 2,
                            "{\"tokenAttributes\":[{\"name\":\"token-slot\",\"content\":[{\"data\":\"slot-7\"}]}],"
                                    + "\"tokenProfileAttributes\":[{\"name\":\"profile-policy\","
                                    + "\"content\":[{\"data\":\"signing\"}]}]}");
        }

        @Test
        void keepsSigningInTheCachedScope_whenTheKeyMovesBehindTheCache() throws Exception {
            // given
            stubSigning();
            signWithoutEventHistory();
            moveKeyToAnotherProfileBehindTheCache();

            // when
            SqlCapture.Captured<SignDataResponseDto> warm = SqlCapture.during(this::signWithoutEventHistory);

            // then
            assertThat(warm.result().getSignatures().get(0).getData()).isEqualTo(SIGNATURE);
            assertThat(warm.statements()).isEmpty();
            connectorMock
                    .verifyOperationRequestsContaining("sign", 2,
                            "{\"tokenProfileAttributes\":[{\"name\":\"profile-policy\","
                                    + "\"content\":[{\"data\":\"signing\"}]}]}");
        }

        @Test
        void asksForTheSignSchemaAgain_afterTheKeyItemIsEdited() throws Exception {
            // given
            stubSigning();
            signWithoutEventHistory();
            EditKeyItemDto rename = new EditKeyItemDto();
            rename.setName("renamed-private-key");
            cryptographicKeyService.editKeyItem(key.getSecuredUuid(), privateKey.getUuid(), rename);

            // when
            signWithoutEventHistory();

            // then
            connectorMock.verifyOperationAttributesRequests("sign", 2);
        }

        @Test
        void asksForTheSignSchemaAgain_afterTheConnectorIsApproved() throws Exception {
            // given
            stubSigning();
            signWithoutEventHistory();
            Connector awaitingApproval = connectorRepository.findByUuid(connector.getUuid()).orElseThrow();
            awaitingApproval.setStatus(ConnectorStatus.WAITING_FOR_APPROVAL);
            connectorRepository.save(awaitingApproval);
            connectorService.approve(connector.getSecuredUuid());

            // when
            signWithoutEventHistory();

            // then
            connectorMock.verifyOperationAttributesRequests("sign", 2);
        }

        @Test
        void asksForTheSignSchemaAgain_afterTheConnectorReconnects() throws Exception {
            // given — the connector stays connected throughout
            stubSigning();
            signWithoutEventHistory();
            connectorService.reconnect(connector.getSecuredUuid());

            // when
            signWithoutEventHistory();

            // then
            connectorMock.verifyOperationAttributesRequests("sign", 2);
        }

        @Test
        void readsTheTokenAndProfileRowsAgain_afterTheConnectorReconnects() throws Exception {
            // given
            stubSigning();
            signWithoutEventHistory();
            connectorService.reconnect(connector.getSecuredUuid());

            // when
            SqlCapture.Captured<SignDataResponseDto> signature = SqlCapture.during(this::signWithoutEventHistory);

            // then
            assertThat(signature.statements()).filteredOn(sql -> sql.contains("attribute_content_2_object")).hasSize(2);
        }

        @Test
        void sendsUpdatedTokenAttributes_onceTheTokenWriterCommits() throws Exception {
            // given
            stubSigning();
            signWithoutEventHistory();
            String updatedSlot = "slot-9";
            tokenInstanceReferenceWriter
                    .updateAttributes(token.getUuid(), connector.getUuid(), List.of(),
                            List.of(stringAttribute(tokenSlotUuid, "token-slot", updatedSlot)), List.of());

            // when
            signWithoutEventHistory();

            // then
            connectorMock
                    .verifyOperationRequestsContaining("sign", 1,
                            "{\"tokenAttributes\":[{\"name\":\"token-slot\",\"content\":[{\"data\":\"" + updatedSlot
                                    + "\"}]}]}");
        }

        @Test
        void sendsUpdatedProfileAttributes_onceTheProfileWriterCommits() throws Exception {
            // given
            stubSigning();
            signWithoutEventHistory();
            String updatedPolicy = "archiving";
            EditTokenProfileRequestDto edit = new EditTokenProfileRequestDto();
            edit.setCustomAttributes(List.of());
            edit.setAttributes(List.of(stringAttribute(profilePolicyUuid, "profile-policy", updatedPolicy)));
            tokenProfileWriter.update(token.getUuid(), profile.getUuid(), edit);

            // when
            signWithoutEventHistory();

            // then
            connectorMock
                    .verifyOperationRequestsContaining("sign", 1,
                            "{\"tokenProfileAttributes\":[{\"name\":\"profile-policy\"," + "\"content\":[{\"data\":\""
                                    + updatedPolicy + "\"}]}]}");
        }

        @Test
        void sendsTheDecryptedTokenSecretEachTime_whileTheCacheKeepsItEncrypted() throws Exception {
            // given
            stubSigning();
            String tokenPin = "pin-4711";
            persistEncryptedAttribute(Resource.TOKEN, token.getUuid(), "token-pin", tokenPin);

            // when
            signWithoutEventHistory();
            signWithoutEventHistory();

            // then
            connectorMock
                    .verifyOperationRequestsContaining("sign", 2,
                            "{\"tokenAttributes\":[{\"name\":\"token-pin\",\"content\":[{\"data\":\"" + tokenPin
                                    + "\"}]}]}");
            ObjectAttributeContent cachedPin = keyOperationCache
                    .storedAttributes(Resource.TOKEN, token.getUuid(), connector.getUuid())
                    .stream()
                    .filter(row -> row.name().equals("token-pin"))
                    .findFirst()
                    .orElseThrow();
            Object cachedPinData = cachedPin.contentItem().getData();
            assertThat(cachedPin.encryptedContent()).isNotNull().doesNotContain(tokenPin);
            assertThat(cachedPinData).isNull();
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private SignDataResponseDto signWithoutEventHistory() throws Exception {
            return internalOperationService
                    .signDataWithoutEventHistory(token.getSecuredParentUuid(), profile.getSecuredUuid(), key.getUuid(),
                            privateKey.getUuid(), signRequest());
        }

        private void stubSigning() {
            connectorMock
                    .stubOperationAttributes("sign", signSchema())
                    .stubOperation("sign", "{\"signatures\":[{\"identifier\":\"0\",\"data\":\"" + SIGNATURE + "\"}]}");
        }

        private void persistEncryptedAttribute(Resource resource, UUID objectUuid, String name, String content)
                throws Exception {
            UUID attributeUuid = UUID.randomUUID();
            DataAttributeV3 definition = DataAttributeV3Builder
                    .aDataAttribute()
                    .withUuid(attributeUuid)
                    .withName(name)
                    .build();
            definition.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);
            attributeEngine.updateDataAttributeDefinitions(connector.getUuid(), null, List.of(definition));
            attributeEngine
                    .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                            .builder(resource, objectUuid)
                            .connector(connector.getUuid())
                            .build(), List.of(stringAttribute(attributeUuid, name, content)));
        }
    }

    // ── CvcRequestSigning ─────────────────────────────────────────────────────

    @Nested
    class CvcRequestSigning {

        @Test
        void returnsHashOfSelectedAlgorithm_whenEcdsaWithSha384IsSelected() throws Exception {
            // given
            KeyPair keyPair = PkiFixtures.keyPair("secp384r1");
            CryptographicKey ecdsaKey = seedEcdsaKey(keyPair.getPublic());
            var sha384 = SignatureAlgorithm.SHA384_WITH_ECDSA;
            connectorMock.stubSignatureAlgorithmAttribute(sha384);

            // when
            CvcSigningKey signingKey = internalOperationService
                    .resolveCvcSigningKey(ecdsaKey.getUuid(), profile.getUuid(),
                            List.of(SignatureAlgorithmAttribute.request(sha384)));

            // then
            assertThat(signingKey.algorithm())
                    .isEqualTo(new CvcSignatureAlgorithm("SHA-384", CvcSignatureAlgorithm.Scheme.ECDSA));
            assertThat(signingKey.publicKeyInfo()).isEqualTo(keyPair.getPublic().getEncoded());
            connectorMock.verifyNoOperationRequest("sign");
        }

        @Test
        void returnsRsaAlgorithm_whenRsaWithSha256IsSelected() throws Exception {
            // given
            persistPublicKeyItem(rsaKeyPair().getPublic());
            connectorMock.stubOperationAttributes("sign", signSchema());
            List<RequestAttribute> rsaAttributes = sha256WithRsa();

            // when
            CvcSigningKey signingKey = internalOperationService
                    .resolveCvcSigningKey(key.getUuid(), profile.getUuid(), rsaAttributes);

            // then
            assertThat(signingKey.algorithm())
                    .isEqualTo(new CvcSignatureAlgorithm("SHA-256", CvcSignatureAlgorithm.Scheme.RSA_PKCS1_V1_5));
            connectorMock.verifyNoOperationRequest("sign");
        }

        @Test
        void returnsPlainSignatureTheRequestVerifiesWith_whenEcdsaKeySigns() throws Exception {
            // given
            KeyPair keyPair = PkiFixtures.keyPair("secp256r1");
            CryptographicKey ecdsaKey = seedEcdsaKey(keyPair.getPublic());
            var sha256 = SignatureAlgorithm.SHA256_WITH_ECDSA;
            connectorMock.stubSignatureAlgorithmAttribute(sha256).stubRealSigning(keyPair.getPrivate(), sha256);
            List<RequestAttribute> attributes = List.of(SignatureAlgorithmAttribute.request(sha256));
            CvcPublicKey cvcKey = CvcRequestBuilder
                    .keyOf(keyPair.getPublic().getEncoded(),
                            new CvcSignatureAlgorithm("SHA-256", CvcSignatureAlgorithm.Scheme.ECDSA));
            byte[] body = CvcRequestBuilder.body(cvcKey, "SEILMTERM00005", "SEILMDV00001");

            // when
            byte[] signature = internalOperationService
                    .signCvcRequestBody(ecdsaKey.getUuid(), profile.getUuid(), attributes, body);

            // then
            CvcRequest request = CvcCodec.parseRequest(CvcRequestBuilder.request(body, signature));
            assertThat(signature).hasSize(64);
            assertThat(CvcCrypto.verifyInner(request)).isTrue();
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private CryptographicKey seedEcdsaKey(PublicKey publicKey) {
            return cryptographicKeySeeder
                    .seedKey("v2-ecdsa-key", profile, token,
                            KeyItemSpec
                                    .signingPrivateKey(KeyAlgorithm.ECDSA)
                                    .withKeyMeta(buildProviderHandle("hsm-key-17")),
                            KeyItemSpec
                                    .verifyingPublicKey(KeyAlgorithm.ECDSA)
                                    .withMaterial(KeyFormat.SPKI,
                                            Base64.getEncoder().encodeToString(publicKey.getEncoded())));
        }
    }

    // ---- fixtures ----

    private Connector persistV2Connector(String url) {
        Connector value = new Connector();
        value.setName("operations-provider-v2");
        value.setUrl(url);
        value.setVersion(ConnectorVersion.V2);
        value.setStatus(ConnectorStatus.CONNECTED);
        return connectorRepository.save(value);
    }

    private ConnectorInterfaceEntity persistCryptographyInterface(Connector owner) {
        ConnectorInterfaceEntity value = new ConnectorInterfaceEntity();
        value.setConnector(owner);
        value.setConnectorUuid(owner.getUuid());
        value.setInterfaceCode(ConnectorInterface.CRYPTOGRAPHY);
        value.setVersion("v2");
        value.setFeatures(List.of(FeatureFlag.STATELESS));
        value = connectorInterfaceRepository.save(value);
        owner.getInterfaces().add(value);
        return value;
    }

    private TokenInstanceReference persistToken(ConnectorInterfaceEntity iface, String name) {
        TokenInstanceReference value = new TokenInstanceReference();
        value.setName(name);
        value.setConnector(connector);
        value.setConnectorUuid(connector.getUuid());
        value.setConnectorInterface(iface);
        value.setKind("SOFT");
        value.setStatus(TokenInstanceStatus.ACTIVATED);
        return tokenInstanceReferenceRepository.save(value);
    }

    private TokenProfile persistProfile(List<KeyUsage> usages) {
        TokenProfile value = new TokenProfile();
        value.setName("profile-" + UUID.randomUUID());
        value.setTokenInstanceReference(token);
        value.setTokenInstanceName(token.getName());
        value.setEnabled(true);
        value.setUsage(usages);
        return tokenProfileRepository.save(value);
    }

    private CryptographicKey persistKey() {
        CryptographicKey value = new CryptographicKey();
        value.setName("v2-key");
        value.setTokenProfile(profile);
        value.setTokenInstanceReference(token);
        return cryptographicKeyRepository.save(value);
    }

    /** Moves the key as another node would, leaving this node's cached key item in place. */
    private void moveKeyToAnotherProfileBehindTheCache() {
        key.setTokenProfile(persistProfile(List.of(KeyUsage.SIGN, KeyUsage.ENCRYPT)));
        key = cryptographicKeyRepository.save(key);
    }

    private static List<MetadataAttribute> buildProviderHandle(String opaqueHandle) {
        MetadataAttributeV3 handle = new MetadataAttributeV3();
        handle.setUuid(UUID.randomUUID().toString());
        handle.setName("provider-handle");
        handle.setType(AttributeType.META);
        handle.setContentType(AttributeContentType.STRING);
        handle.setProperties(new MetadataAttributeProperties());
        handle.setContent(List.of(new StringAttributeContentV3(opaqueHandle)));
        return List.of(handle);
    }

    private CryptographicKeyItem persistKeyItem(KeyType type, String opaqueHandle) {
        CryptographicKeyItem value = new CryptographicKeyItem();
        value.setKey(key);
        value.setKeyUuid(key.getUuid());
        value.setType(type);
        value.setKeyAlgorithm(KeyAlgorithm.RSA);
        value.setFormat(KeyFormat.PRKI);
        value.setLength(2048);
        value.setState(KeyState.ACTIVE);
        value.setEnabled(true);
        value.setUsage(List.of(KeyUsage.SIGN, KeyUsage.VERIFY, KeyUsage.ENCRYPT, KeyUsage.DECRYPT));
        value.setKeyMeta(buildProviderHandle(opaqueHandle));
        return cryptographicKeyItemRepository.save(value);
    }

    private void persistPublicKeyItem(PublicKey publicKey) {
        CryptographicKeyItem item = persistKeyItem(KeyType.PUBLIC_KEY, "hsm-key-17-pub");
        item.setFormat(KeyFormat.SPKI);
        item.setKeyData(Base64.getEncoder().encodeToString(publicKey.getEncoded()));
        cryptographicKeyItemRepository.save(item);
    }

    private static KeyPair rsaKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static List<RequestAttribute> sha256WithRsa() {
        return List
                .of(RsaSignatureAttributes.buildRequestRsaSigScheme(RsaSignatureScheme.PKCS1_v1_5),
                        RsaSignatureAttributes.buildRequestDigest(DigestAlgorithm.SHA_256));
    }

    private static String signatureResponse(byte[] signature) {
        return "{\"signatures\":[{\"identifier\":\"0\",\"data\":\"" + Base64.getEncoder().encodeToString(signature)
                + "\"}]}";
    }

    private UUID persistAttribute(Resource resource, UUID objectUuid, String name, String content) throws Exception {
        UUID attributeUuid = UUID.randomUUID();
        attributeEngine
                .updateDataAttributeDefinitions(connector.getUuid(), null, List
                        .of(DataAttributeV3Builder.aDataAttribute().withUuid(attributeUuid).withName(name).build()));
        attributeEngine
                .updateObjectDataAttributesContent(
                        ObjectAttributeContentInfo.builder(resource, objectUuid).connector(connector.getUuid()).build(),
                        List.of(stringAttribute(attributeUuid, name, content)));
        return attributeUuid;
    }

    private static RequestAttributeV3 stringAttribute(UUID attributeUuid, String name, String content) {
        return new RequestAttributeV3(attributeUuid, name, AttributeContentType.STRING,
                List.of(new StringAttributeContentV3(content)));
    }

    private void advertiseDataDigestSigning() {
        connectorMock.stubInfoAdvertising(FeatureFlag.DATA_DIGEST_SIGNING);
        cryptographyInterface.setFeatures(List.of(FeatureFlag.STATELESS, FeatureFlag.DATA_DIGEST_SIGNING));
        connectorInterfaceRepository.save(cryptographyInterface);
    }

    private void stubSignResponse() {
        connectorMock
                .stubOperationAttributes("sign", signSchema())
                .stubOperation("sign", "{\"signatures\":[{\"identifier\":\"0\",\"data\":\"" + SIGNATURE + "\"}]}");
    }

    private static SignDataRequestDto signRequest() {
        SignDataRequestDto request = new SignDataRequestDto();
        request.setSignatureAttributes(sha256WithRsa());
        request.setData(List.of(signatureData(DATA)));
        return request;
    }

    private static SignatureRequestData signatureData(String base64) {
        SignatureRequestData item = new SignatureRequestData();
        item.setData(base64);
        return item;
    }

    private CryptographicKeyEventHistory onlyEvent(KeyEvent event) {
        List<CryptographicKeyEventHistory> events = eventHistoryRepository
                .findAll()
                .stream()
                .filter(history -> history.getEvent() == event)
                .toList();
        assertEquals(1, events.size());
        return events.get(0);
    }

    private static String signSchema(String... otherDefinitions) {
        String signatureAlgorithm = "{\"uuid\":\"" + SignatureAlgorithmAttribute.ATTRIBUTE_UUID + "\",\"name\":\""
                + SignatureAlgorithmAttribute.NAME + "\",\"type\":\"data\",\"contentType\":\"string\",\"version\":3,"
                + "\"properties\":{\"label\":\"Signature Algorithm\",\"visible\":true,\"required\":true,"
                + "\"readOnly\":false,\"list\":true,\"multiSelect\":false},"
                + "\"content\":[{\"contentType\":\"string\",\"data\":\"SHA256withRSA\"}]}";
        return Stream
                .concat(Stream.of(signatureAlgorithm), Stream.of(otherDefinitions))
                .collect(Collectors.joining(",", "[", "]"));
    }

    private static String dataAttributeJson(String name, boolean required) {
        return dataAttributeJson(UUID.randomUUID(), name, required);
    }

    private static String dataAttributeJson(UUID uuid, String name, boolean required) {
        return "{\"uuid\":\"" + uuid + "\",\"name\":\"" + name + "\",\"type\":\"data\",\"contentType\":\"string\","
                + "\"version\":3,\"properties\":{\"label\":\"" + name + "\",\"visible\":true,\"required\":" + required
                + ",\"readOnly\":false,\"list\":false,\"multiSelect\":false}}";
    }
}

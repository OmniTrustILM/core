package com.otilm.core.integration.service;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.v2.ClientCertificateDataResponseDto;
import com.otilm.api.model.core.v2.ClientCertificateIssueRequestDto;
import com.otilm.core.attribute.CvcRequestAttributes;
import com.otilm.core.certificate.type.cvc.CvcCodec;
import com.otilm.core.certificate.type.cvc.CvcCrypto;
import com.otilm.core.certificate.type.cvc.CvcRequest;
import com.otilm.core.certificate.type.cvc.CvcSignatureAlgorithm;
import com.otilm.core.certificate.type.cvc.CvcSigningKey;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CvcCertificateRequestEntity;
import com.otilm.core.dao.entity.TokenProfile;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRequestRepository;
import com.otilm.core.dao.repository.Connector2FunctionGroupRepository;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.FunctionGroupRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.TokenProfileRepository;
import com.otilm.core.service.CryptographicOperationExternalService;
import com.otilm.core.service.CryptographicOperationInternalService;
import com.otilm.core.service.v2.ClientOperationExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CvcFixtures;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.PkiFixtures;
import com.otilm.core.util.builders.AuthorityFixtures;
import com.otilm.core.util.builders.V3ConnectorStubs;
import com.otilm.core.util.mockbeans.ProducerMocks;
import com.otilm.core.util.seeders.CryptographicKeySeeder;
import com.otilm.core.util.seeders.CryptographicKeySeeder.KeyItemSpec;
import java.security.KeyPair;
import java.security.Security;
import java.security.Signature;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.filter.annotation.TypeExcludeFilters;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import static com.otilm.core.util.builders.RequestAttributeV3Builder.aCustomAttribute;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@Import(ProducerMocks.class)
@TypeExcludeFilters(ProducerMocks.MockedProducersTypeExcludeFilter.class)
class ClientOperationServiceCvcRequestITest extends BaseSpringBootTest {

    private static final String HOLDER = "SEILMTERM00009";
    private static final String AUTHORITY = "SEILMDV00001";

    @Autowired
    private ClientOperationExternalService clientOperationService;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateRequestRepository certificateRequestRepository;
    @Autowired
    private TokenProfileRepository tokenProfileRepository;
    @Autowired
    private CryptographicKeySeeder cryptographicKeySeeder;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private FunctionGroupRepository functionGroupRepository;
    @Autowired
    private Connector2FunctionGroupRepository connector2FunctionGroupRepository;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private ConnectorInterfaceRepository connectorInterfaceRepository;

    @MockitoBean
    private CryptographicOperationInternalService cryptographicOperationService;
    @MockitoBean
    private CryptographicOperationExternalService cryptographicOperationExternalService;

    private WireMockServer wireMockServer;
    private AuthorityFixtures.Fixture authority;

    @BeforeEach
    void startTheConnector() {
        Security.addProvider(new BouncyCastleProvider());
        wireMockServer = new WireMockServer(LoopbackWireMock.options());
        wireMockServer.start();
        WireMock.configureFor(LoopbackWireMock.HOST, wireMockServer.port());
        authority = AuthorityFixtures
                .v3Authority(new AuthorityFixtures.Repos(connectorRepository, functionGroupRepository,
                        connector2FunctionGroupRepository, authorityInstanceReferenceRepository, raProfileRepository,
                        connectorInterfaceRepository), wireMockServer);
        V3ConnectorStubs.stubAttributesAndValidate(wireMockServer);
        wireMockServer
                .stubFor(WireMock
                        .post(WireMock.urlEqualTo("/v3/authorityProvider/authorities/certificateTypes"))
                        .willReturn(WireMock.okJson("[{\"certificateType\":\"CVC\"}]")));
        wireMockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v3/authorityProvider/authorities/caCertificates"))
                        .willReturn(WireMock
                                .okJson("{\"certificates\":[{\"certificateData\":\""
                                        + Base64.getEncoder().encodeToString(CvcFixtures.read("dv.cvc-der"))
                                        + "\",\"meta\":[],\"certificateType\":\"CVC\"}]}")));
    }

    @AfterEach
    void stopTheConnector() {
        wireMockServer.stop();
    }

    @Test
    void storesRequestBuiltFromTheKey_whenRaProfileIsOnCvcAuthority() throws Exception {
        // given
        KeyPair keyPair = PkiFixtures.keyPair();
        CryptographicKey key = storeKey();
        givenTheTokenSignsWith(keyPair);
        ClientCertificateIssueRequestDto request = new ClientCertificateIssueRequestDto();
        request.setCertificateType(CertificateType.CVC);
        request.setKeyUuid(key.getUuid());
        request.setTokenProfileUuid(key.getTokenProfile().getUuid());
        request.setSignatureAttributes(List.of());
        request.setCsrAttributes(buildHolderReferenceAttributes(HOLDER));
        request.setAttributes(List.of());

        // when
        ClientCertificateDataResponseDto response = clientOperationService
                .issueCertificate(authority.authority().getSecuredParentUuid(), authority.raProfile().getSecuredUuid(),
                        request, null);

        // then
        Certificate stored = certificateRepository.findById(UUID.fromString(response.getUuid())).orElseThrow();
        CertificateRequestEntity storedRequest = certificateRequestRepository
                .findByUuid(stored.getCertificateRequestUuid())
                .orElseThrow();
        CvcCertificateRequestEntity cvcRequest = CvcCertificateRequestEntity.fromOrNull(storedRequest);
        assertThat(cvcRequest).isNotNull();
        assertThat(cvcRequest.getHolderReference()).isEqualTo(HOLDER);
        assertThat(cvcRequest.getAuthorityReference()).isEqualTo(AUTHORITY);
        CvcRequest parsed = CvcCodec.parseRequest(Base64.getDecoder().decode(storedRequest.getContent()));
        assertThat(CvcCrypto.verifyInner(parsed)).isTrue();
    }

    @Test
    void namesTheHolderReferenceAsMissing_whenTheRequestAttributesAreOmitted() throws Exception {
        // given
        KeyPair keyPair = PkiFixtures.keyPair();
        CryptographicKey key = storeKey();
        givenTheTokenSignsWith(keyPair);
        ClientCertificateIssueRequestDto request = new ClientCertificateIssueRequestDto();
        request.setCertificateType(CertificateType.CVC);
        request.setKeyUuid(key.getUuid());
        request.setTokenProfileUuid(key.getTokenProfile().getUuid());
        request.setSignatureAttributes(List.of());
        request.setCsrAttributes(null);
        request.setAttributes(List.of());

        // when
        ThrowingCallable issuing = () -> clientOperationService
                .issueCertificate(authority.authority().getSecuredParentUuid(), authority.raProfile().getSecuredUuid(),
                        request, null);

        // then
        assertThatThrownBy(issuing).hasMessageContaining("required Data attribute holderReference is not provided");
    }

    @Test
    void refusesTheRequest_andStoresNone_whenTheKeyUsesAnotherCurveThanTheCvca() throws Exception {
        // given
        KeyPair otherCurve = PkiFixtures.keyPair("secp384r1");
        CryptographicKey key = storeKey();
        givenTheTokenSignsWith(otherCurve);
        ClientCertificateIssueRequestDto request = new ClientCertificateIssueRequestDto();
        request.setCertificateType(CertificateType.CVC);
        request.setKeyUuid(key.getUuid());
        request.setTokenProfileUuid(key.getTokenProfile().getUuid());
        request.setSignatureAttributes(List.of());
        request.setCsrAttributes(buildHolderReferenceAttributes(HOLDER));
        request.setAttributes(List.of());
        long requestsBefore = certificateRequestRepository.count();

        // when
        ThrowingCallable issuing = () -> clientOperationService
                .issueCertificate(authority.authority().getSecuredParentUuid(), authority.raProfile().getSecuredUuid(),
                        request, null);

        // then
        assertThatThrownBy(issuing).hasMessageContaining("domain parameters of the issuing CVCA");
        assertThat(certificateRequestRepository.count()).isEqualTo(requestsBefore);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void givenTheTokenSignsWith(KeyPair keyPair) throws Exception {
        when(cryptographicOperationService.resolveCvcSigningKey(any(), any(), any()))
                .thenReturn(new CvcSigningKey(keyPair.getPublic().getEncoded(),
                        new CvcSignatureAlgorithm("SHA-256", CvcSignatureAlgorithm.Scheme.ECDSA)));
        when(cryptographicOperationService.signCvcRequestBody(any(), any(), any(), any())).thenAnswer(invocation -> {
            Signature signature = Signature.getInstance("SHA256withPLAIN-ECDSA", "BC");
            signature.initSign(keyPair.getPrivate());
            signature.update(invocation.<byte[]>getArgument(3));
            return signature.sign();
        });
    }

    private static List<RequestAttribute> buildHolderReferenceAttributes(String value) {
        return List
                .of(aCustomAttribute()
                        .withUuid(CvcRequestAttributes.HOLDER_REFERENCE_UUID)
                        .withName(CvcRequestAttributes.HOLDER_REFERENCE_ATTRIBUTE_NAME)
                        .withStringContent(value)
                        .build());
    }

    private CryptographicKey storeKey() {
        TokenProfile tokenProfile = tokenProfileRepository.save(new TokenProfile());
        return cryptographicKeySeeder
                .seedKey("cvc-request-key", tokenProfile, null, KeyItemSpec.signingPrivateKey(KeyAlgorithm.ECDSA),
                        KeyItemSpec.verifyingPublicKey(KeyAlgorithm.ECDSA));
    }
}

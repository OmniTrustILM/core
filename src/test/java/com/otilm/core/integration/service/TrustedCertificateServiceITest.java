package com.otilm.core.integration.service;

import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificateDto;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificateRequestDto;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.dao.entity.TrustedCertificateSync;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.dao.repository.TrustedCertificateSyncRepository;
import com.otilm.core.helpers.CertificateGeneratorHelper;
import com.otilm.core.helpers.CertificateUploader;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.provisioning.ProvisioningException;
import com.otilm.core.provisioning.TrustedCertificateProvisioningDTO;
import com.otilm.core.provisioning.TrustedCertificateProvisioningRequestDTO;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.TrustedCertificateExternalService;
import com.otilm.core.service.TrustedCertificateInternalService;
import com.otilm.core.service.impl.CertificateServiceImpl;
import com.otilm.core.service.impl.TrustedCertificateServiceImpl;
import com.otilm.core.service.trust.PlatformTrustImportPendingException;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.WireMockPorts;
import com.otilm.core.util.mockbeans.ProducerMocks;
import java.lang.reflect.Constructor;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.time.Month;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.stream.Collectors;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.filter.annotation.TypeExcludeFilters;
import org.springframework.context.annotation.Import;
import org.springframework.security.access.AccessDeniedException;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.anyRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.anyUrl;
import static com.github.tomakehurst.wiremock.client.WireMock.delete;
import static com.github.tomakehurst.wiremock.client.WireMock.deleteRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The deprecated v1 API, an adapter over the v2 service that shows platform trust in its 2.20.0 shape. */
@Import(ProducerMocks.class)
@TypeExcludeFilters(ProducerMocks.MockedProducersTypeExcludeFilter.class)
class TrustedCertificateServiceITest extends BaseSpringBootTest {

    private static final String TEST_UUID = "abfbc322-29e1-11ed-a261-0242ac120002";
    private static final String BASE_PATH = "/api/v1/trusted-certificates";
    private static final String APPLY_PATH = BASE_PATH + "/apply";
    private static final String PLATFORM_UUID = "11111111-29e1-11ed-a261-0242ac120002";

    @RegisterExtension
    static WireMockExtension wireMockServer = WireMockExtension
            .newInstance()
            .options(wireMockConfig().port(WireMockPorts.PROVISIONING_API))
            .build();

    @Autowired
    private TrustedCertificateExternalService v1Service;
    @Autowired
    private TrustedCertificateWriter writer;
    @Autowired
    private TrustedCertificateRepository trustedCertificateRepository;
    @Autowired
    private TrustedCertificateSyncRepository syncRepository;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateServiceImpl certificateService;

    private CertificateUploader certificateUploader;

    @BeforeEach
    void completeThePlatformImport() {
        certificateUploader = new CertificateUploader(certificateService);
        writer.recordSyncSucceeded(OffsetDateTime.now());
    }

    @Test
    void trustsTheFileForThePlatform_whenV1CreatesACertificateNewToTheInventory() throws Exception {
        // given
        stubCreate(PLATFORM_UUID);
        stubApplyStartsADeployment();
        X509Certificate caNewToTheInventory = generateRootCa();

        // when
        TrustedCertificateDto created = v1Service.createTrustedCertificate(v1Request(caNewToTheInventory));

        // then
        assertThat(created.getUuid()).isEqualTo(PLATFORM_UUID);
        TrustedCertificate row = trustedCertificateRepository.findByPlatformUuid(PLATFORM_UUID).orElseThrow();
        assertThat(row.isPlatform()).isTrue();
        assertThat(row.isValidation()).isFalse();
        assertThat(certificateRepository.findByFingerprint(CertificateUtil.getThumbprint(caNewToTheInventory)))
                .isPresent();
        wireMockServer
                .verify(1, postRequestedFor(urlPathEqualTo(BASE_PATH)).withQueryParam("deferApply", equalTo("true")));
        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
    }

    @Test
    void addsThePlatformPurpose_whenV1CreatesACertificateTrustedForValidation() throws Exception {
        // given
        stubCreate(PLATFORM_UUID);
        stubApplyStartsADeployment();
        X509Certificate generated = generateRootCa();
        TrustedCertificate validationOnly = persistRow(generated, true, false);

        // when
        TrustedCertificateDto created = v1Service.createTrustedCertificate(v1Request(generated));

        // then
        assertThat(created.getUuid()).isEqualTo(PLATFORM_UUID);
        TrustedCertificate row = trustedCertificateRepository.findById(validationOnly.getUuid()).orElseThrow();
        assertThat(row.isValidation()).isTrue();
        assertThat(row.isPlatform()).isTrue();
        assertThat(row.getPlatformUuid()).isEqualTo(PLATFORM_UUID);
    }

    @Test
    void answersConflict_whenV1CreatesACertificateTrustedForThePlatform() throws Exception {
        // given
        X509Certificate generated = generateRootCa();
        persistRow(generated, false, true);

        // when
        ThrowingCallable create = () -> v1Service.createTrustedCertificate(v1Request(generated));

        // then
        assertThatThrownBy(create).isInstanceOf(AlreadyExistException.class);
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void refusesAndStoresNothing_whenV1CreatesAnEndEntityCertificate() throws Exception {
        // given
        X509Certificate endEntity = generateEndEntity();

        // when
        ThrowingCallable create = () -> v1Service.createTrustedCertificate(v1Request(endEntity));

        // then
        assertThatThrownBy(create)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("Certificate is not a CA or self-signed certificate");
        assertThat(certificateRepository.findByFingerprint(CertificateUtil.getThumbprint(endEntity))).isEmpty();
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void refusesAndStoresNothing_whenV1CreatesAChainOfCertificates() throws Exception {
        // given — a chain file: PEM certificates one after another
        X509Certificate first = generateRootCa();
        byte[] chain = (pemOf(first) + pemOf(generateRootCa())).getBytes(StandardCharsets.US_ASCII);

        // when
        ThrowingCallable create = () -> v1Service.createTrustedCertificate(aV1Request(chain));

        // then
        assertThatThrownBy(create)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("not a single X.509 certificate");
        assertThat(certificateRepository.findByFingerprint(CertificateUtil.getThumbprint(first))).isEmpty();
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void refusesAndStoresNothing_whenV1CreatesAPkcs7Bundle() throws Exception {
        // given
        X509Certificate first = generateRootCa();
        byte[] bundle = CertificateFactory
                .getInstance("X.509")
                .generateCertPath(List.of(first, generateRootCa()))
                .getEncoded("PKCS7");

        // when
        ThrowingCallable create = () -> v1Service.createTrustedCertificate(aV1Request(bundle));

        // then
        assertThatThrownBy(create)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("not a single X.509 certificate");
        assertThat(certificateRepository.findByFingerprint(CertificateUtil.getThumbprint(first))).isEmpty();
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void deniesV1Create_whenTheCallerMayNotCreateCertificates() throws Exception {
        // given
        denyResourceAccess(Resource.CERTIFICATE, ResourceAction.CREATE);
        X509Certificate caNewToTheInventory = generateRootCa();

        // when
        ThrowingCallable create = () -> v1Service.createTrustedCertificate(v1Request(caNewToTheInventory));

        // then
        assertThatThrownBy(create).isInstanceOf(AccessDeniedException.class);
        assertThat(certificateRepository.count()).isZero();
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void deniesV1Create_whenTheCallerMayNotCreateCertificatesEvenForAnInventoryCa() throws Exception {
        // given
        X509Certificate generated = generateRootCa();
        certificateUploader.upload(generated);
        denyResourceAccess(Resource.CERTIFICATE, ResourceAction.CREATE);

        // when
        ThrowingCallable create = () -> v1Service.createTrustedCertificate(v1Request(generated));

        // then
        assertThatThrownBy(create).isInstanceOf(AccessDeniedException.class);
        assertThat(trustedCertificateRepository.count()).isZero();
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void leavesNoPlatformIntent_whenThePlatformRefusesAV1Create() throws Exception {
        // given
        wireMockServer.stubFor(post(urlPathEqualTo(BASE_PATH)).willReturn(aResponse().withStatus(400)));
        X509Certificate generated = generateRootCa();
        ThrowingCallable refusedCreate = () -> v1Service.createTrustedCertificate(v1Request(generated));
        assertThatThrownBy(refusedCreate).isInstanceOf(ProvisioningException.class);
        boolean intentLeftBehind = trustedCertificateRepository.count() > 0;
        wireMockServer.resetAll();
        stubCreate(PLATFORM_UUID);
        stubApplyStartsADeployment();

        // when
        TrustedCertificateDto retried = v1Service.createTrustedCertificate(v1Request(generated));

        // then
        assertThat(intentLeftBehind).isFalse();
        assertThat(retried.getUuid()).isEqualTo(PLATFORM_UUID);
    }

    @Test
    void keepsTheValidationRowAsItWas_whenThePlatformRefusesAV1Create() throws Exception {
        // given
        wireMockServer.stubFor(post(urlPathEqualTo(BASE_PATH)).willReturn(aResponse().withStatus(400)));
        X509Certificate generated = generateRootCa();
        TrustedCertificate validationOnly = persistRow(generated, true, false);

        // when
        ThrowingCallable create = () -> v1Service.createTrustedCertificate(v1Request(generated));

        // then
        assertThatThrownBy(create).isInstanceOf(ProvisioningException.class);
        TrustedCertificate row = trustedCertificateRepository.findById(validationOnly.getUuid()).orElseThrow();
        assertThat(row.isValidation()).isTrue();
        assertThat(row.isPlatform()).isFalse();
        assertThat(row.isPlatformRemovalPending()).isFalse();
    }

    @Test
    void trustsTheFile_whenV1SendsPemWithTextBeforeTheCertificate() throws Exception {
        // given — a PKCS#12 export, which provisioning accepted in 2.20.0
        stubCreate(PLATFORM_UUID);
        stubApplyStartsADeployment();
        X509Certificate generated = generateRootCa();
        byte[] exported = ("Bag Attributes\n    localKeyID: 01 00 00 00\nsubject=CN=Exported CA\n" + pemOf(generated))
                .getBytes(StandardCharsets.US_ASCII);

        // when
        TrustedCertificateDto created = v1Service.createTrustedCertificate(aV1Request(exported));

        // then
        assertThat(created.getUuid()).isEqualTo(PLATFORM_UUID);
        assertThat(certificateRepository.findByFingerprint(CertificateUtil.getThumbprint(generated))).isPresent();
    }

    @Test
    void restoresThePlatformTrust_whenV1CreatesACertificateWhoseRemovalIsPending() throws Exception {
        // given
        String recreatedPlatformUuid = "33333333-29e1-11ed-a261-0242ac120002";
        stubCreate(recreatedPlatformUuid);
        stubApplyStartsADeployment();
        X509Certificate generated = generateRootCa();
        TrustedCertificate removal = persistRow(generated, false, true);
        writer.markRemovalPending(removal.getUuid());

        // when
        TrustedCertificateDto created = v1Service.createTrustedCertificate(v1Request(generated));

        // then
        assertThat(created.getUuid()).isEqualTo(recreatedPlatformUuid);
        TrustedCertificate row = trustedCertificateRepository.findById(removal.getUuid()).orElseThrow();
        assertThat(row.isPlatform()).isTrue();
        assertThat(row.isPlatformRemovalPending()).isFalse();
        assertThat(row.getPlatformUuid()).isEqualTo(recreatedPlatformUuid);
    }

    @Test
    void returnsTheRowToItsRemoval_whenThePlatformRefusesAV1CreateOfACertificateBeingRemoved() throws Exception {
        // given
        wireMockServer.stubFor(post(urlPathEqualTo(BASE_PATH)).willReturn(aResponse().withStatus(400)));
        X509Certificate generated = generateRootCa();
        TrustedCertificate removal = persistRow(generated, false, true);
        writer.markRemovalPending(removal.getUuid());
        OffsetDateTime removingSince = OffsetDateTime.now().minusMinutes(5).truncatedTo(ChronoUnit.SECONDS);
        writer.recordObserved(removal.getUuid(), TrustedCertificatePlatformState.REMOVING, null, removingSince);

        // when
        ThrowingCallable create = () -> v1Service.createTrustedCertificate(v1Request(generated));

        // then
        assertThatThrownBy(create).isInstanceOf(ProvisioningException.class);
        TrustedCertificate row = trustedCertificateRepository.findById(removal.getUuid()).orElseThrow();
        assertThat(row.isPlatform()).isFalse();
        assertThat(row.isPlatformRemovalPending()).isTrue();
        assertThat(row.getPlatformUuid()).isEqualTo(PLATFORM_UUID);
        assertThat(row.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVING);
        assertThat(row.getPlatformStateCheckedAt().toInstant()).isEqualTo(removingSince.toInstant());
    }

    @Test
    void dropsOnlyThePlatformPurpose_whenV1DeletesACertificateTrustedForBoth() throws Exception {
        // given
        wireMockServer
                .stubFor(delete(urlPathEqualTo(BASE_PATH + "/" + PLATFORM_UUID))
                        .willReturn(aResponse().withStatus(204)));
        stubApplyStartsADeployment();
        TrustedCertificate both = persistRow(generateRootCa(), true, true);

        // when
        v1Service.deleteTrustedCertificate(SecuredUUID.fromString(PLATFORM_UUID));

        // then
        TrustedCertificate row = trustedCertificateRepository.findById(both.getUuid()).orElseThrow();
        assertThat(row.isValidation()).isTrue();
        assertThat(row.isPlatform()).isFalse();
        assertThat(row.isPlatformRemovalPending()).isTrue();
        assertThat(row.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVING);
        wireMockServer
                .verify(1, deleteRequestedFor(urlPathEqualTo(BASE_PATH + "/" + PLATFORM_UUID))
                        .withQueryParam("deferApply", equalTo("true")));
        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
    }

    @Test
    void answersNotFound_whenV1DeletesAnUnknownPlatformUuid() {
        // given — no row carries this platform uuid
        SecuredUUID unknown = SecuredUUID.fromString(TEST_UUID);

        // when
        ThrowingCallable delete = () -> v1Service.deleteTrustedCertificate(unknown);

        // then
        assertThatThrownBy(delete).isInstanceOf(NotFoundException.class);
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void listsPlatformTrustUnderProvisioningUuidsWithoutCallingIt_whenListingV1() throws Exception {
        // given
        persistRow(generateRootCa(), true, true);
        persistRow(generateRootCa(), true, false);
        TrustedCertificate removal = persistRow(generateRootCa(), false, true, "22222222-29e1-11ed-a261-0242ac120002");
        writer.markRemovalPending(removal.getUuid());
        Certificate withoutPlatformUuid = certificateUploader.upload(generateRootCa());
        writer
                .insert(X509CertificateEntity.from(withoutPlatformUuid), false, true,
                        TrustedCertificatePlatformState.FAILED);

        // when
        List<TrustedCertificateDto> listed = v1Service.listTrustedCertificates();

        // then
        assertThat(listed).extracting(TrustedCertificateDto::getUuid).containsExactly(PLATFORM_UUID);
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void writesTheItemAsProvisioningDid_whenReadingV1() throws Exception {
        // given — what saas-provisioning answers for a certificate Core stored there: the PEM it was sent, a
        // colon-separated upper-case SHA-1 thumbprint and its SAN string
        X509Certificate caWithSans = generateRootCaWithSans();
        Certificate ca = certificateUploader.upload(caWithSans);
        TrustedCertificate row = writer
                .insert(X509CertificateEntity.from(ca), false, true, TrustedCertificatePlatformState.APPLIED);
        writer.recordPlatformUuid(row.getUuid(), PLATFORM_UUID);
        String provisioningThumbprint = provisioningThumbprintOf(caWithSans);
        String provisioningSan = "DNS:a.example.com,DNS:b.example.com,IP:192.0.2.10";
        byte[] provisioningContent = pemOf(caWithSans).getBytes(StandardCharsets.US_ASCII);

        // when
        TrustedCertificateDto item = v1Service.getTrustedCertificate(SecuredUUID.fromString(PLATFORM_UUID));

        // then
        assertThat(item.getUuid()).isEqualTo(PLATFORM_UUID);
        assertThat(item.getThumbprint()).isEqualTo(provisioningThumbprint);
        assertThat(item.getSan()).isEqualTo(provisioningSan);
        assertThat(item.getCertificateContent()).isEqualTo(provisioningContent);
        String commonName = caWithSans.getSubjectX500Principal().getName().substring("CN=".length());
        assertThat(item.getSubject()).isEqualTo(commonName);
        assertThat(item.getIssuer()).isEqualTo(commonName);
        assertThat(item.getSerialNumber())
                .isEqualTo(caWithSans.getSerialNumber().toString(16).toUpperCase(Locale.ROOT));
    }

    @Test
    void showsTheDistinguishedName_whenV1GetsACertificateWithoutACommonName() throws Exception {
        // given
        String withoutCommonName = "O=V1 CA without a common name " + UUID.randomUUID();
        persistRow(CertificateGeneratorHelper.generateCACertificate(null, withoutCommonName), false, true,
                PLATFORM_UUID);

        // when
        TrustedCertificateDto item = v1Service.getTrustedCertificate(SecuredUUID.fromString(PLATFORM_UUID));

        // then
        assertThat(item.getSubject()).isEqualTo(withoutCommonName);
    }

    @Test
    void listsTheLatestExpiryFirst_whenListingV1() throws Exception {
        // given — the certificate trusted first expires first
        Date now = new Date();
        X509Certificate expiresSooner = CertificateGeneratorHelper
                .generateCACertificate(null, "CN=V1 CA sooner " + UUID.randomUUID(), now,
                        new Date(now.getTime() + 365L * 86_400_000L));
        X509Certificate expiresLater = CertificateGeneratorHelper
                .generateCACertificate(null, "CN=V1 CA later " + UUID.randomUUID(), now,
                        new Date(now.getTime() + 730L * 86_400_000L));
        persistRow(expiresSooner, false, true, "33333333-29e1-11ed-a261-0242ac120003");
        persistRow(expiresLater, false, true, "44444444-29e1-11ed-a261-0242ac120004");

        // when
        List<TrustedCertificateDto> listed = v1Service.listTrustedCertificates();

        // then
        assertThat(listed)
                .extracting(TrustedCertificateDto::getUuid)
                .containsExactly("44444444-29e1-11ed-a261-0242ac120004", "33333333-29e1-11ed-a261-0242ac120003");
    }

    @Test
    void answersNotFound_whenV1GetsAValidationOnlyRowOrAPendingRemoval() throws Exception {
        // given
        String removalPlatformUuid = "22222222-29e1-11ed-a261-0242ac120002";
        TrustedCertificate removal = persistRow(generateRootCa(), true, true, removalPlatformUuid);
        writer.setPurposes(removal.getUuid(), true, false);

        // when
        ThrowingCallable get = () -> v1Service.getTrustedCertificate(SecuredUUID.fromString(removalPlatformUuid));

        // then
        assertThatThrownBy(get).isInstanceOf(NotFoundException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"list", "get", "create", "delete"})
    void answersServiceUnavailable_whenTheImportHasNotRun(String operation) throws Exception {
        // given — the sync record as the migration leaves it, before the first import
        TrustedCertificateSync sync = syncRepository.findById(TrustedCertificateSync.SINGLETON_UUID).orElseThrow();
        sync.setInitialImportDone(false);
        syncRepository.save(sync);
        byte[] content = pemOf(generateRootCa()).getBytes(StandardCharsets.US_ASCII);

        // when
        ThrowingCallable call = switch (operation) {
            case "list" -> () -> v1Service.listTrustedCertificates();
            case "get" -> () -> v1Service.getTrustedCertificate(SecuredUUID.fromString(TEST_UUID));
            case "create" -> () -> v1Service.createTrustedCertificate(aV1Request(content));
            default -> () -> v1Service.deleteTrustedCertificate(SecuredUUID.fromString(TEST_UUID));
        };

        // then
        assertThatThrownBy(call)
                .isInstanceOf(PlatformTrustImportPendingException.class)
                .hasMessageContaining("Platform trust is still being imported; retry later");
        assertThat(certificateRepository.count()).isZero();
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    @Test
    void dependsOnlyOnTheInternalService_whenServingV1() {
        // given — v1 holds no provisioning client, repository or writer of its own

        // when
        List<Class<?>> collaborators = Arrays
                .stream(TrustedCertificateServiceImpl.class.getDeclaredConstructors())
                .map(Constructor::getParameterTypes)
                .flatMap(Arrays::stream)
                .collect(Collectors.toList());

        // then
        assertThat(collaborators).containsExactly(TrustedCertificateInternalService.class);
    }

    @Test
    void keepsThePlatformTrustAndFails_whenThePlatformRefusesAV1Delete() throws Exception {
        // given
        wireMockServer
                .stubFor(delete(urlPathEqualTo(BASE_PATH + "/" + PLATFORM_UUID))
                        .willReturn(aResponse().withStatus(500)));
        TrustedCertificate both = persistRow(generateRootCa(), true, true);

        // when
        ThrowingCallable delete = () -> v1Service.deleteTrustedCertificate(SecuredUUID.fromString(PLATFORM_UUID));

        // then
        assertThatThrownBy(delete).isInstanceOf(ProvisioningException.class);
        TrustedCertificate row = trustedCertificateRepository.findById(both.getUuid()).orElseThrow();
        assertThat(row.isPlatform()).isTrue();
        assertThat(row.isValidation()).isTrue();
        assertThat(row.isPlatformRemovalPending()).isFalse();
        assertThat(row.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.APPLIED);
        wireMockServer.verify(0, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
    }

    // The records below override equals/hashCode/toString to handle their byte[] field
    // by content rather than by reference. These tests lock in that contract so a future
    // "simplification" that drops the overrides cannot silently reintroduce reference
    // equality on the certificate bytes (Sonar rule java:S6218).

    @Test
    void testProvisioningDTO_equalsAndHashCode_useByteArrayContent() {
        byte[] contentA1 = "cert-A".getBytes();
        byte[] contentA2 = "cert-A".getBytes(); // distinct array instance, same content
        byte[] contentB = "cert-B".getBytes();
        LocalDateTime notBefore = LocalDateTime.of(2024, Month.JANUARY, 1, 0, 0);
        LocalDateTime notAfter = LocalDateTime.of(2025, Month.DECEMBER, 31, 23, 59);

        TrustedCertificateProvisioningDTO a1 = new TrustedCertificateProvisioningDTO(TEST_UUID, contentA1, "CN=CA",
                "DNS:x", "1", "CN=x", "AB:CD", notBefore, notAfter, null, null);
        TrustedCertificateProvisioningDTO a2 = new TrustedCertificateProvisioningDTO(TEST_UUID, contentA2, "CN=CA",
                "DNS:x", "1", "CN=x", "AB:CD", notBefore, notAfter, null, null);
        TrustedCertificateProvisioningDTO b = new TrustedCertificateProvisioningDTO(TEST_UUID, contentB, "CN=CA",
                "DNS:x", "1", "CN=x", "AB:CD", notBefore, notAfter, null, null);

        assertEquals(a1, a2, "records with structurally identical bytes must compare equal");
        assertEquals(a1.hashCode(), a2.hashCode(), "structural equality requires equal hash codes");
        assertNotEquals(a1, b, "differing certificate bytes must produce non-equal records");
        assertNotEquals(a1.hashCode(), b.hashCode(), "differing bytes must drive a different hash");
    }

    @Test
    void testProvisioningDTO_equals_detectsNonArrayFieldDifferences() {
        byte[] content = "cert".getBytes();
        TrustedCertificateProvisioningDTO base = new TrustedCertificateProvisioningDTO(TEST_UUID, content, "CN=CA",
                "DNS:x", "1", "CN=x", "AB:CD", null, null, null, null);
        TrustedCertificateProvisioningDTO differentUuid = new TrustedCertificateProvisioningDTO(
                "00000000-0000-0000-0000-000000000000", content, "CN=CA", "DNS:x", "1", "CN=x", "AB:CD", null, null,
                null, null);

        assertNotEquals(base, differentUuid);
    }

    @Test
    void testProvisioningDTO_equals_handlesNullAndForeignTypes() {
        TrustedCertificateProvisioningDTO dto = new TrustedCertificateProvisioningDTO(TEST_UUID, "cert".getBytes(), "i",
                "s", "n", "su", "th", null, null, null, null);

        assertNotEquals(null, dto);
        assertNotEquals("not-a-dto", dto);
    }

    @Test
    void testProvisioningDTO_toString_rendersByteArrayLengthInsteadOfRawBytes() {
        byte[] content = new byte[1216];
        TrustedCertificateProvisioningDTO dto = new TrustedCertificateProvisioningDTO(TEST_UUID, content, "CN=CA",
                "DNS:x", "1", "CN=x", "AB:CD", null, null, null, null);

        String s = dto.toString();
        assertTrue(s.contains("byte[1216]"), "toString should render the byte[] length, was: " + s);
        assertFalse(s.contains("[B@"), "toString must not leak the default Object[] representation");
        assertTrue(s.contains(TEST_UUID), "toString should include other fields");
    }

    @Test
    void testProvisioningRequestDTO_equalsAndHashCode_useByteArrayContent() {
        TrustedCertificateProvisioningRequestDTO r1 = new TrustedCertificateProvisioningRequestDTO("cert".getBytes());
        TrustedCertificateProvisioningRequestDTO r2 = new TrustedCertificateProvisioningRequestDTO("cert".getBytes());
        TrustedCertificateProvisioningRequestDTO r3 = new TrustedCertificateProvisioningRequestDTO("other".getBytes());

        assertEquals(r1, r2);
        assertEquals(r1.hashCode(), r2.hashCode());
        assertNotEquals(r1, r3);
        assertNotEquals(r1.hashCode(), r3.hashCode());
        assertNotEquals(null, r1);
    }

    @Test
    void testProvisioningRequestDTO_toString_rendersByteArrayLength() {
        TrustedCertificateProvisioningRequestDTO request = new TrustedCertificateProvisioningRequestDTO(new byte[42]);

        String s = request.toString();
        assertTrue(s.contains("byte[42]"), "toString should render the byte[] length, was: " + s);
        assertFalse(s.contains("[B@"), "toString must not leak the default Object[] representation");
    }

    @Test
    void leavesOutACertificateThePlatformNoLongerHolds_whenListingV1() throws Exception {
        // given — the comparison found the platform no longer holds the certificate
        TrustedCertificate missing = persistRow(generateRootCa(), false, true);
        writer.recordObserved(missing.getUuid(), TrustedCertificatePlatformState.MISSING, null, OffsetDateTime.now());

        // when
        List<TrustedCertificateDto> listed = v1Service.listTrustedCertificates();

        // then
        assertThat(listed).isEmpty();
    }

    @Test
    void throwsNotFound_whenReadingV1ForACertificateThePlatformNoLongerHolds() throws Exception {
        // given
        TrustedCertificate missing = persistRow(generateRootCa(), false, true);
        writer.recordObserved(missing.getUuid(), TrustedCertificatePlatformState.MISSING, null, OffsetDateTime.now());

        // when
        ThrowingCallable get = () -> v1Service.getTrustedCertificate(SecuredUUID.fromString(PLATFORM_UUID));

        // then
        assertThatThrownBy(get).isInstanceOf(NotFoundException.class);
    }

    @Test
    void answersConflictPointingToReapply_whenV1CreatesACertificateThePlatformNoLongerHolds() throws Exception {
        // given
        X509Certificate generated = generateRootCa();
        TrustedCertificate missing = persistRow(generated, false, true);
        writer.recordObserved(missing.getUuid(), TrustedCertificatePlatformState.MISSING, null, OffsetDateTime.now());

        // when
        ThrowingCallable create = () -> v1Service.createTrustedCertificate(v1Request(generated));

        // then
        assertThatThrownBy(create)
                .isInstanceOf(AlreadyExistException.class)
                .hasMessageContaining("the platform no longer holds it")
                .hasMessageContaining("Re-apply");
        wireMockServer.verify(0, anyRequestedFor(anyUrl()));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static X509Certificate generateRootCa() throws Exception {
        return CertificateGeneratorHelper.generateCACertificate(null, "CN=V1 CA " + UUID.randomUUID());
    }

    private static X509Certificate generateEndEntity() throws Exception {
        KeyPair caKeyPair = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        X509Certificate issuer = CertificateGeneratorHelper.generateCACertificate(caKeyPair, "CN=Issuing CA");
        KeyPair leafKeyPair = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        return CertificateGeneratorHelper
                .generateEndEntityCertificate(caKeyPair, issuer, leafKeyPair, "CN=leaf.example.com", null);
    }

    private static X509Certificate generateRootCaWithSans() throws Exception {
        KeyPair keyPair = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        X500Name name = new X500Name("CN=V1 CA with SANs " + UUID.randomUUID());
        Date start = new Date();
        Date end = new Date(start.getTime() + 365L * 86_400_000L);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name,
                BigInteger.valueOf(System.currentTimeMillis()), start, end, name, keyPair.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        builder
                .addExtension(Extension.subjectAlternativeName, false,
                        new GeneralNames(new GeneralName[]{
                                new GeneralName(GeneralName.dNSName, "a.example.com"),
                                new GeneralName(GeneralName.iPAddress, "192.0.2.10"),
                                new GeneralName(GeneralName.dNSName, "b.example.com")}));
        return new JcaX509CertificateConverter()
                .getCertificate(
                        builder.build(new JcaContentSignerBuilder("SHA256WithRSA").build(keyPair.getPrivate())));
    }

    private TrustedCertificate persistRow(X509Certificate generated, boolean validation, boolean platform)
            throws Exception {
        return persistRow(generated, validation, platform, platform ? PLATFORM_UUID : null);
    }

    private TrustedCertificate persistRow(X509Certificate generated, boolean validation, boolean platform,
            String platformUuid) throws Exception {
        Certificate certificate = certificateUploader.upload(generated);
        TrustedCertificatePlatformState state = platform ? TrustedCertificatePlatformState.APPLIED : null;
        TrustedCertificate row = writer.insert(X509CertificateEntity.from(certificate), validation, platform, state);
        if (platformUuid != null) {
            writer.recordPlatformUuid(row.getUuid(), platformUuid);
        }
        return row;
    }

    private static TrustedCertificateRequestDto v1Request(X509Certificate certificate) throws Exception {
        return aV1Request(pemOf(certificate).getBytes(StandardCharsets.US_ASCII));
    }

    private static TrustedCertificateRequestDto aV1Request(byte[] content) {
        TrustedCertificateRequestDto request = new TrustedCertificateRequestDto();
        request.setCertificateContent(content);
        return request;
    }

    private static String pemOf(X509Certificate certificate) throws Exception {
        String body = Base64
                .getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(certificate.getEncoded());
        return "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n";
    }

    private static String provisioningThumbprintOf(X509Certificate certificate) throws Exception {
        byte[] sha1 = MessageDigest.getInstance("SHA-1").digest(certificate.getEncoded());
        return HexFormat.ofDelimiter(":").withUpperCase().formatHex(sha1);
    }

    private static void stubCreate(String platformUuid) {
        wireMockServer
                .stubFor(post(urlPathEqualTo(BASE_PATH))
                        .withQueryParam("deferApply", equalTo("true"))
                        .willReturn(okJson("{\"uuid\":\"%s\"}".formatted(platformUuid)).withStatus(201)));
    }

    private static void stubApplyStartsADeployment() {
        wireMockServer
                .stubFor(post(urlPathEqualTo(APPLY_PATH))
                        .willReturn(okJson("{\"deploymentId\":4512,\"configurationVersion\":\"v7\"}").withStatus(202)));
    }
}

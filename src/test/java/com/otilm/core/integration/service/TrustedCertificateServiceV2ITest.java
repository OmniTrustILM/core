package com.otilm.core.integration.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import com.github.tomakehurst.wiremock.verification.LoggedRequest;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.certificate.CertificateResponseDto;
import com.otilm.api.model.client.certificate.CertificateSearchRequestDto;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.client.certificate.SearchRequestDto;
import com.otilm.api.model.client.certificate.SearchSortRequestDto;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificateApplyState;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformSource;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePurpose;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateAddRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateApplyRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateBulkItemDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateBulkResultDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateLastApplyDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateListDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificatePlatformDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateRemoveRequestDto;
import com.otilm.api.model.client.trustedcertificate.v2.TrustedCertificateUpdateRequestDto;
import com.otilm.api.model.common.PaginationResponseDto;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateDto;
import com.otilm.api.model.core.certificate.CertificateSubjectType;
import com.otilm.api.model.core.search.FilterConditionOperator;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.api.model.core.search.SearchFieldDataDto;
import com.otilm.api.model.core.search.SortDirection;
import com.otilm.api.model.core.secret.UploadedFile;
import com.otilm.api.model.core.settings.CertificateSettingsDto;
import com.otilm.api.model.core.settings.CertificateValidationSettingsDto;
import com.otilm.api.model.core.settings.PlatformSettingsDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.helpers.CertificateGeneratorHelper;
import com.otilm.core.helpers.CertificateUploader;
import com.otilm.core.messaging.jms.producers.ValidationProducer;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.trust.InventoryTrustMatch;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.impl.CertificateServiceImpl;
import com.otilm.core.service.v2.TrustedCertificateExternalService;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import com.otilm.core.settings.SettingsCache;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.WireMockPorts;
import com.otilm.core.util.builders.SearchRequestDtoBuilder;
import com.otilm.core.util.mockbeans.ProducerMocks;
import com.zaxxer.hikari.HikariDataSource;
import com.zaxxer.hikari.HikariPoolMXBean;
import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.filter.annotation.TypeExcludeFilters;
import org.springframework.context.annotation.Import;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.delete;
import static com.github.tomakehurst.wiremock.client.WireMock.deleteRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.SearchRequestDtoBuilder.aSearchRequest;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.verify;

@Import(ProducerMocks.class)
@TypeExcludeFilters(ProducerMocks.MockedProducersTypeExcludeFilter.class)
class TrustedCertificateServiceV2ITest extends BaseSpringBootTest {

    private static final String BASE_PATH = "/api/v1/trusted-certificates";
    private static final String APPLY_PATH = BASE_PATH + "/apply";
    private static final String PLATFORM_UUID = "abfbc322-29e1-11ed-a261-0242ac120002";

    @RegisterExtension
    static WireMockExtension wireMockServer = WireMockExtension
            .newInstance()
            .options(wireMockConfig().port(WireMockPorts.PROVISIONING_API))
            .build();

    @Autowired
    private TrustedCertificateExternalService trustedCertificateService;
    @Autowired
    private TrustedCertificateWriter writer;
    @Autowired
    private TrustedCertificateRepository trustedCertificateRepository;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private X509CertificateRepository x509CertificateRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private CertificateServiceImpl certificateService;
    @Autowired
    private SettingsCache settingsCache;
    @Autowired
    private ValidationProducer validationProducer;
    @Autowired
    private DataSource dataSource;

    private CertificateUploader certificateUploader;

    @BeforeEach
    void createUploader() {
        certificateUploader = new CertificateUploader(certificateService);
    }

    @Test
    void trustsTheCaForBothPurposes_whenAddingFromTheInventory() throws Exception {
        // given
        stubCreate(PLATFORM_UUID);
        stubApplyStartsADeployment();
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        Certificate ca = certificateUploader.upload(generated);
        TrustedCertificateAddRequestDto request = anAddRequest(List.of(ca.getUuid().toString()),
                EnumSet.allOf(TrustedCertificatePurpose.class));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isTrue();
            assertThat(item.getReference()).isEqualTo(ca.getUuid().toString());
        });
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(ca.getUuid()).orElseThrow();
        assertThat(result.getItems().getFirst().getUuid()).isEqualTo(row.getUuid().toString());
        assertThat(row.isValidation()).isTrue();
        assertThat(row.isPlatform()).isTrue();
        assertThat(row.getPlatformUuid()).isEqualTo(PLATFORM_UUID);
        assertThat(row.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.APPLYING);
        assertThat(x509CertificateRepository.findByUuid(ca.getUuid()).orElseThrow().getTrustedCa()).isTrue();
        assertThat(sentCertificates()).containsExactly(generated);
        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
    }

    @Test
    void failsOnlyTheEndEntityItem_whenAddingItWithACa() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        Certificate endEntity = certificateUploader.upload(generateEndEntity());
        TrustedCertificateAddRequestDto request = anAddRequest(
                List.of(endEntity.getUuid().toString(), ca.getUuid().toString()),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems()).hasSize(2);
        assertThat(result.getItems().get(0)).satisfies(item -> {
            assertThat(item.getReference()).isEqualTo(endEntity.getUuid().toString());
            assertThat(item.isSuccess()).isFalse();
            assertThat(item.getMessage()).isEqualTo("Certificate is not a CA or self-signed certificate");
            assertThat(item.getUuid()).isNull();
        });
        assertThat(result.getItems().get(1).isSuccess()).isTrue();
        assertThat(trustedCertificateRepository.findByCertificateUuid(endEntity.getUuid())).isEmpty();
        assertThat(trustedCertificateRepository.findByCertificateUuid(ca.getUuid())).isPresent();
    }

    @Test
    void trustsTheUploadedCertificate_whenAddingByFile() throws Exception {
        // given
        X509Certificate caNewToTheInventory = generateRootCa(Validity.TEN_YEARS);
        String fingerprint = CertificateUtil.getThumbprint(caNewToTheInventory);
        TrustedCertificateAddRequestDto request = anAddRequest(fileOf(caNewToTheInventory),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isTrue();
            assertThat(item.getReference()).isEqualTo(fingerprint);
        });
        Certificate uploaded = certificateRepository.findByFingerprint(fingerprint).orElseThrow();
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(uploaded.getUuid()).orElseThrow();
        assertThat(row.isValidation()).isTrue();
        assertThat(row.isPlatform()).isFalse();
        assertThat(row.getPlatformState()).isNull();
    }

    @Test
    void linksTheInventoryCertificate_whenAddingByFileACertificateAlreadyUploaded() throws Exception {
        // given
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        Certificate alreadyUploaded = certificateUploader.upload(generated);
        TrustedCertificateAddRequestDto request = anAddRequest(fileOf(generated),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> assertThat(item.isSuccess()).isTrue());
        assertThat(trustedCertificateRepository.findByCertificateUuid(alreadyUploaded.getUuid())).isPresent();
        assertThat(certificateRepository.count()).isEqualTo(1);
    }

    @Test
    void leavesNothingInTheInventory_whenAddingAnExpiredCaByFile() throws Exception {
        // given
        X509Certificate expiredCa = generateRootCa(Validity.EXPIRED_YESTERDAY);
        String fingerprint = CertificateUtil.getThumbprint(expiredCa);
        TrustedCertificateAddRequestDto request = anAddRequest(fileOf(expiredCa),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isFalse();
            assertThat(item.getMessage()).isEqualTo("Certificate has expired");
            assertThat(item.getReference()).isEqualTo(fingerprint);
        });
        assertThat(certificateRepository.findByFingerprint(fingerprint)).isEmpty();
        assertThat(trustedCertificateRepository.count()).isZero();
    }

    @Test
    void throwsAccessDenied_whenAddingByFileWithoutCertificateCreate() throws Exception {
        // given
        denyResourceAccess(Resource.CERTIFICATE, ResourceAction.CREATE);
        TrustedCertificateAddRequestDto request = anAddRequest(fileOf(generateRootCa(Validity.TEN_YEARS)),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        ThrowingCallable add = () -> trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThatThrownBy(add).isInstanceOf(AccessDeniedException.class);
        assertThat(certificateRepository.count()).isZero();
        assertThat(trustedCertificateRepository.count()).isZero();
    }

    @Test
    void throwsAccessDenied_whenAddingWithoutTrustedCertificateCreate() throws Exception {
        // given
        denyResourceAccess(Resource.TRUSTED_CERTIFICATE, ResourceAction.CREATE);
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificateAddRequestDto request = anAddRequest(List.of(ca.getUuid().toString()),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        ThrowingCallable add = () -> trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThatThrownBy(add).isInstanceOf(AccessDeniedException.class);
        assertThat(trustedCertificateRepository.count()).isZero();
    }

    @Test
    void reportsEachDistinctCertificateOnce_whenAddingDuplicateAndUnknownUuids() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        String unknownUuid = UUID.randomUUID().toString();
        TrustedCertificateAddRequestDto request = anAddRequest(
                List.of(ca.getUuid().toString(), ca.getUuid().toString(), unknownUuid),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems())
                .extracting(TrustedCertificateBulkItemDto::getReference, TrustedCertificateBulkItemDto::isSuccess,
                        TrustedCertificateBulkItemDto::getMessage)
                .containsExactly(tuple(ca.getUuid().toString(), true, null),
                        tuple(unknownUuid, false, "Certificate not found"));
    }

    @Test
    void refusesTheCertificate_whenAddingOneThatIsAlreadyTrusted() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        writer.insert(X509CertificateEntity.from(ca), true, false, null);
        TrustedCertificateAddRequestDto request = anAddRequest(List.of(ca.getUuid().toString()),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isFalse();
            assertThat(item.getMessage()).isEqualTo("Certificate is already trusted");
        });
    }

    @Test
    void throwsValidation_whenAddingAnEmptyListWithoutContent() {
        // given
        TrustedCertificateAddRequestDto emptyRequest = anAddRequest(List.of(),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        ThrowingCallable add = () -> trustedCertificateService.addTrustedCertificates(emptyRequest);

        // then
        assertThatThrownBy(add).isInstanceOf(ValidationException.class);
        assertThat(trustedCertificateRepository.count()).isZero();
    }

    @Test
    void throwsValidation_whenAddingUuidsAndContentTogether() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificateAddRequestDto bothSources = anAddRequest(List.of(ca.getUuid().toString()),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));
        bothSources.setCertificateContent(fileOf(generateRootCa(Validity.TEN_YEARS)));

        // when
        ThrowingCallable add = () -> trustedCertificateService.addTrustedCertificates(bothSources);

        // then
        assertThatThrownBy(add).isInstanceOf(ValidationException.class);
        assertThat(trustedCertificateRepository.count()).isZero();
    }

    @Test
    void throwsValidation_whenAddingContentThatIsNotACertificate() {
        // given
        var notACertificate = new UploadedFile("not a certificate".getBytes(StandardCharsets.UTF_8));
        TrustedCertificateAddRequestDto request = anAddRequest(notACertificate,
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        ThrowingCallable add = () -> trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThatThrownBy(add).isInstanceOf(ValidationException.class);
        assertThat(certificateRepository.count()).isZero();
    }

    @Test
    void throwsValidation_whenAddingContentThatHoldsAChainOfCertificates() throws Exception {
        // given — a chain file: PEM certificates one after another
        String chain = pemOf(generateRootCa(Validity.TEN_YEARS)) + pemOf(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificateAddRequestDto request = anAddRequest(
                new UploadedFile(chain.getBytes(StandardCharsets.US_ASCII)),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        ThrowingCallable add = () -> trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThatThrownBy(add).isInstanceOf(ValidationException.class);
        assertThat(certificateRepository.count()).isZero();
        assertThat(trustedCertificateRepository.count()).isZero();
    }

    @Test
    void throwsValidation_whenAddingAPkcs7BundleOfTwoCertificates() throws Exception {
        // given
        byte[] bundle = pkcs7Of(generateRootCa(Validity.TEN_YEARS), generateRootCa(Validity.TEN_YEARS));
        TrustedCertificateAddRequestDto request = anAddRequest(new UploadedFile(bundle),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        ThrowingCallable add = () -> trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThatThrownBy(add).isInstanceOf(ValidationException.class);
        assertThat(certificateRepository.count()).isZero();
        assertThat(trustedCertificateRepository.count()).isZero();
    }

    @Test
    void throwsValidation_whenAddingAPemPkcs7BlockOfTwoCertificates() throws Exception {
        // given
        byte[] bundle = pkcs7Of(generateRootCa(Validity.TEN_YEARS), generateRootCa(Validity.TEN_YEARS));
        String pemBundle = "-----BEGIN PKCS7-----\n" + Base64.getMimeEncoder().encodeToString(bundle)
                + "\n-----END PKCS7-----\n";
        TrustedCertificateAddRequestDto request = anAddRequest(
                new UploadedFile(pemBundle.getBytes(StandardCharsets.US_ASCII)),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        ThrowingCallable add = () -> trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThatThrownBy(add).isInstanceOf(ValidationException.class);
        assertThat(certificateRepository.count()).isZero();
        assertThat(trustedCertificateRepository.count()).isZero();
    }

    @Test
    void throwsValidation_whenABinaryChainNamesAPemHeaderInItsFirstCertificate() throws Exception {
        // given — DER certificates one after another, the first holding PEM header text in its subject
        String nameWithPemHeaderText = "Trusted CA -----BEGIN example";
        byte[] chain = oneAfterAnother(generateRootCaNamed(nameWithPemHeaderText, Validity.TEN_YEARS).getEncoded(),
                generateRootCa(Validity.TEN_YEARS).getEncoded());
        TrustedCertificateAddRequestDto request = anAddRequest(new UploadedFile(chain),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        ThrowingCallable add = () -> trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThatThrownBy(add).isInstanceOf(ValidationException.class);
        assertThat(certificateRepository.count()).isZero();
        assertThat(trustedCertificateRepository.count()).isZero();
    }

    @Test
    void throwsValidation_whenAPkcs7BundleIsFollowedByAnotherCertificate() throws Exception {
        // given — a bundle of one certificate, then a DER certificate after it
        byte[] bundleThenCertificate = oneAfterAnother(pkcs7Of(generateRootCa(Validity.TEN_YEARS)),
                generateRootCa(Validity.TEN_YEARS).getEncoded());
        TrustedCertificateAddRequestDto request = anAddRequest(new UploadedFile(bundleThenCertificate),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        ThrowingCallable add = () -> trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThatThrownBy(add).isInstanceOf(ValidationException.class);
        assertThat(certificateRepository.count()).isZero();
        assertThat(trustedCertificateRepository.count()).isZero();
    }

    @ParameterizedTest
    @ValueSource(strings = {"\n", "\r\n", "\0\0"})
    void trustsTheCertificate_whenBinaryContentEndsInBytesThatStartNoStructure(String trailingBytes) throws Exception {
        // given — one DER certificate followed by a line break or padding, which the inventory parser reads past
        byte[] certificateThenTrailingBytes = oneAfterAnother(generateRootCa(Validity.TEN_YEARS).getEncoded(),
                trailingBytes.getBytes(StandardCharsets.ISO_8859_1));
        TrustedCertificateAddRequestDto request = anAddRequest(new UploadedFile(certificateThenTrailingBytes),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> assertThat(item.isSuccess()).isTrue());
        assertThat(trustedCertificateRepository.count()).isOne();
    }

    @Test
    void throwsValidation_whenABinaryFileEndsInATruncatedCertificate() throws Exception {
        // given — a DER certificate followed by the first half of another
        byte[] first = generateRootCa(Validity.TEN_YEARS).getEncoded();
        byte[] second = generateRootCa(Validity.TEN_YEARS).getEncoded();
        byte[] truncatedChain = Arrays.copyOf(first, first.length + second.length / 2);
        System.arraycopy(second, 0, truncatedChain, first.length, second.length / 2);
        TrustedCertificateAddRequestDto request = anAddRequest(new UploadedFile(truncatedChain),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        ThrowingCallable add = () -> trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThatThrownBy(add).isInstanceOf(ValidationException.class);
        assertThat(certificateRepository.count()).isZero();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "-----BEGIN CERTIFICATE-----\n@@@@\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nMIIB\n",
            "-----BEGIN PKCS7-----\nMIIB\n-----END PKCS7-----\n"})
    void throwsValidation_whenABlockAfterTheFirstCertificateCannotBeRead(String unreadableBlock) throws Exception {
        // given — a damaged chain file: a corrupt body, a last block cut off before its END line, or a bundle whose
        // contents are cut off
        String damagedChain = pemOf(generateRootCa(Validity.TEN_YEARS)) + unreadableBlock;
        TrustedCertificateAddRequestDto request = anAddRequest(
                new UploadedFile(damagedChain.getBytes(StandardCharsets.US_ASCII)),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        ThrowingCallable add = () -> trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThatThrownBy(add).isInstanceOf(ValidationException.class);
        assertThat(certificateRepository.count()).isZero();
    }

    @Test
    void failsTheItem_whenTheFileMatchesAnInventoryCertificateWithoutContent() throws Exception {
        // given — a delete running meanwhile leaves the matched certificate without content
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        certificateRepository
                .saveAndFlush(aCertificate()
                        .withFingerprint(CertificateUtil.getThumbprint(generated))
                        .withSubjectType(CertificateSubjectType.ROOT_CA)
                        .withNotAfter(Date.from(OffsetDateTime.now().plusYears(1).toInstant()))
                        .build());
        TrustedCertificateAddRequestDto request = anAddRequest(fileOf(generated),
                EnumSet.of(TrustedCertificatePurpose.PLATFORM));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isFalse();
            assertThat(item.getMessage()).isEqualTo("Certificate has no content");
        });
        assertThat(trustedCertificateRepository.count()).isZero();
    }

    @Test
    void restoresTheRow_whenAddingACertificateWhoseRemovalIsPending() throws Exception {
        // given
        stubCreate(PLATFORM_UUID);
        stubApplyStartsADeployment();
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate removing = persistPlatformRowPendingRemoval(ca);
        TrustedCertificateAddRequestDto request = anAddRequest(List.of(ca.getUuid().toString()),
                EnumSet.allOf(TrustedCertificatePurpose.class));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isTrue();
            assertThat(item.getUuid()).isEqualTo(removing.getUuid().toString());
        });
        TrustedCertificate restored = trustedCertificateRepository.findById(removing.getUuid()).orElseThrow();
        assertThat(restored.isPlatformRemovalPending()).isFalse();
        assertThat(restored.isValidation()).isTrue();
        assertThat(restored.isPlatform()).isTrue();
        assertThat(restored.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.APPLYING);
        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(BASE_PATH)));
        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
    }

    @Test
    void keepsThePendingState_whenThePlatformHasNothingToApply() throws Exception {
        // given
        stubCreate(PLATFORM_UUID);
        stubApply(204);
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificateAddRequestDto request = anAddRequest(List.of(ca.getUuid().toString()),
                EnumSet.of(TrustedCertificatePurpose.PLATFORM));

        // when
        trustedCertificateService.addTrustedCertificates(request);

        // then
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(ca.getUuid()).orElseThrow();
        assertThat(row.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.PENDING);
    }

    @Test
    void reportsNoState_whenThePlatformHasNoApplyEndpoint() throws Exception {
        // given
        stubCreate(PLATFORM_UUID);
        stubApply(404);
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificateAddRequestDto request = anAddRequest(List.of(ca.getUuid().toString()),
                EnumSet.of(TrustedCertificatePurpose.PLATFORM));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems().getFirst().isSuccess()).isTrue();
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(ca.getUuid()).orElseThrow();
        assertThat(row.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.UNKNOWN);
        assertThat(row.getPlatformStateMessage()).isEqualTo("Platform reports no state");
    }

    @Test
    void reportsNoComparisonError_whenThePlatformHasNoApplyEndpoint() throws Exception {
        // given
        stubCreate(PLATFORM_UUID);
        stubApply(404);
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        trustedCertificateService
                .addTrustedCertificates(
                        anAddRequest(List.of(ca.getUuid().toString()), EnumSet.of(TrustedCertificatePurpose.PLATFORM)));

        // when
        TrustedCertificatePlatformDto platform = trustedCertificateService.getPlatformTrust();

        // then
        assertThat(platform.getSync()).isNotNull();
        assertThat(platform.getSync().getLastError()).isNull();
    }

    @Test
    void keepsTheRowRemoving_whenThePlatformHasNoApplyEndpoint() throws Exception {
        // given
        int olderProvisioningAnswer = 405;
        stubDelete(PLATFORM_UUID);
        stubApply(olderProvisioningAnswer);
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate row = persistPlatformRow(ca, TrustedCertificatePlatformState.APPLIED);

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService
                .removeTrustedCertificates(aRemoveRequest(row));

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isTrue();
            assertThat(item.getMessage()).isNull();
        });
        TrustedCertificate removing = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(removing.isPlatformRemovalPending()).isTrue();
        assertThat(removing.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVING);
        assertThat(removing.getPlatformStateMessage()).isNull();
    }

    @Test
    void marksTheRowFailedWithoutApplying_whenThePlatformRefusesTheCreate() throws Exception {
        // given
        wireMockServer
                .stubFor(post(urlPathEqualTo(BASE_PATH))
                        .willReturn(aResponse().withStatus(400).withBody("{\"error\":\"provisioning internals\"}")));
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificateAddRequestDto request = anAddRequest(List.of(ca.getUuid().toString()),
                EnumSet.of(TrustedCertificatePurpose.PLATFORM));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isTrue();
            assertThat(item.getMessage()).isEqualTo("The platform refused the certificate");
        });
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(ca.getUuid()).orElseThrow();
        assertThat(row.isPlatform()).isTrue();
        assertThat(row.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.FAILED);
        assertThat(row.getPlatformStateMessage()).isEqualTo("The platform refused the certificate");
        wireMockServer.verify(0, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
    }

    @Test
    void marksTheExpiringRow_whenListing() throws Exception {
        // given
        enableValidationWithExpiringThreshold(30);
        Certificate expiringSoon = persistValidationRow(generateRootCa(Validity.TEN_DAYS));
        Certificate expiringLater = persistValidationRow(generateRootCa(Validity.NINETY_DAYS));

        // when
        List<TrustedCertificateListDto> listed = listAll();

        // then
        assertThat(listed)
                .extracting(TrustedCertificateListDto::getCertificateUuid, TrustedCertificateListDto::isExpiring)
                .containsExactlyInAnyOrder(tuple(expiringSoon.getUuid().toString(), true),
                        tuple(expiringLater.getUuid().toString(), false));
    }

    @Test
    void marksTheExpiringRow_whenReadingTheDetail() throws Exception {
        // given
        enableValidationWithExpiringThreshold(30);
        Certificate expiringSoon = persistValidationRow(generateRootCa(Validity.TEN_DAYS));
        UUID trustUuid = trustedCertificateRepository
                .findByCertificateUuid(expiringSoon.getUuid())
                .orElseThrow()
                .getUuid();

        // when
        TrustedCertificateDto detail = trustedCertificateService.getTrustedCertificate(SecuredUUID.fromUUID(trustUuid));

        // then
        assertThat(detail.isExpiring()).isTrue();
    }

    @Test
    void doesNotMarkTheExpiredRowExpiring_whenListing() throws Exception {
        // given — expired is not expiring: the UI tells an expired certificate from its own date
        enableValidationWithExpiringThreshold(30);
        Certificate expired = persistValidationRow(generateRootCa(Validity.EXPIRED_YESTERDAY));

        // when
        List<TrustedCertificateListDto> listed = listAll();

        // then
        assertThat(listed)
                .extracting(TrustedCertificateListDto::getCertificateUuid, TrustedCertificateListDto::isExpiring)
                .containsExactly(tuple(expired.getUuid().toString(), false));
    }

    @Test
    void marksTheRowExpiring_whenItsRaProfileHasALongerThreshold() throws Exception {
        // given — the platform's 30 days would not mark a certificate that expires in 90
        enableValidationWithExpiringThreshold(30);
        RaProfile withLongerThreshold = new RaProfile();
        withLongerThreshold.setName("rp-" + UUID.randomUUID());
        withLongerThreshold.setValidationEnabled(true);
        withLongerThreshold.setExpiringThreshold(120);
        withLongerThreshold = raProfileRepository.saveAndFlush(withLongerThreshold);
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.NINETY_DAYS));
        Certificate inRaProfile = certificateRepository.findByUuid(ca.getUuid()).orElseThrow();
        inRaProfile.setRaProfileUuid(withLongerThreshold.getUuid());
        certificateRepository.saveAndFlush(inRaProfile);
        writer.insert(X509CertificateEntity.from(inRaProfile), true, false, null);

        // when
        List<TrustedCertificateListDto> listed = listAll();

        // then
        assertThat(listed)
                .extracting(TrustedCertificateListDto::getCertificateUuid, TrustedCertificateListDto::isExpiring)
                .containsExactly(tuple(ca.getUuid().toString(), true));
    }

    @Test
    void listsTheArchivedRowAsArchived_whenListing() throws Exception {
        // given
        Certificate archived = persistValidationRow(generateRootCa(Validity.TEN_YEARS));
        archive(archived);
        Certificate active = persistValidationRow(generateRootCa(Validity.TEN_YEARS));

        // when
        List<TrustedCertificateListDto> listed = listAll();

        // then
        assertThat(listed)
                .extracting(TrustedCertificateListDto::getCertificateUuid, TrustedCertificateListDto::isArchived)
                .containsExactlyInAnyOrder(tuple(archived.getUuid().toString(), true),
                        tuple(active.getUuid().toString(), false));
    }

    @Test
    void marksTheArchivedRow_whenReadingTheDetail() throws Exception {
        // given
        Certificate archived = persistValidationRow(generateRootCa(Validity.TEN_YEARS));
        archive(archived);
        UUID trustUuid = trustedCertificateRepository.findByCertificateUuid(archived.getUuid()).orElseThrow().getUuid();

        // when
        TrustedCertificateDto detail = trustedCertificateService.getTrustedCertificate(SecuredUUID.fromUUID(trustUuid));

        // then
        assertThat(detail.isArchived()).isTrue();
    }

    @Test
    void describesTheInventoryCertificate_whenReadingTheDetail() throws Exception {
        // given
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        Certificate ca = persistValidationRow(generated);
        UUID trustUuid = trustedCertificateRepository.findByCertificateUuid(ca.getUuid()).orElseThrow().getUuid();

        // when
        TrustedCertificateDto detail = trustedCertificateService.getTrustedCertificate(SecuredUUID.fromUUID(trustUuid));

        // then
        assertThat(detail.getUuid()).isEqualTo(trustUuid.toString());
        assertThat(detail.getCertificateUuid()).isEqualTo(ca.getUuid().toString());
        assertThat(detail.getCertificateContent()).isEqualTo(generated.getEncoded());
        assertThat(detail.getThumbprint()).isEqualTo(CertificateUtil.getThumbprint(generated));
        assertThat(detail.getSubject()).isEqualTo(X509CertificateEntity.from(ca).getSubjectDn());
        assertThat(detail.getNotAfter().toInstant()).isEqualTo(generated.getNotAfter().toInstant());
        assertThat(detail.getPurposes()).containsExactly(TrustedCertificatePurpose.VALIDATION);
        assertThat(detail.getPlatformState()).isNull();
    }

    @Test
    void throwsNotFound_whenReadingAnUnknownTrustedCertificate() {
        // given — no trusted certificate with this uuid
        SecuredUUID unknown = SecuredUUID.fromUUID(UUID.randomUUID());

        // when
        ThrowingCallable getMissing = () -> trustedCertificateService.getTrustedCertificate(unknown);

        // then
        assertThatThrownBy(getMissing).isInstanceOf(NotFoundException.class);
    }

    @Test
    void refreshesTheState_whenListingAnApplyingRow() throws Exception {
        // given
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        Certificate ca = certificateUploader.upload(generated);
        TrustedCertificate row = persistPlatformRow(ca, TrustedCertificatePlatformState.APPLYING);
        stubList(generated, PLATFORM_UUID, "applied");

        // when
        List<TrustedCertificateListDto> listed = listAll();

        // then
        assertThat(listed)
                .singleElement()
                .satisfies(
                        item -> assertThat(item.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.APPLIED));
        assertThat(trustedCertificateRepository.findById(row.getUuid()).orElseThrow().getPlatformState())
                .isEqualTo(TrustedCertificatePlatformState.APPLIED);
    }

    @Test
    void keepsTheStoredState_whenListingARowWhoseUuidThePlatformListsAnotherCertificateUnder() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate row = persistPlatformRow(ca, TrustedCertificatePlatformState.APPLYING);
        X509Certificate replacedUnderTheSameUuid = generateRootCa(Validity.TEN_YEARS);
        stubList(replacedUnderTheSameUuid, PLATFORM_UUID, "applied");

        // when
        listAll();

        // then
        assertThat(trustedCertificateRepository.findById(row.getUuid()).orElseThrow().getPlatformState())
                .isEqualTo(TrustedCertificatePlatformState.APPLYING);
    }

    @Test
    void keepsTheStoredState_whenListingWhileThePlatformIsUnreachable() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        persistPlatformRow(ca, TrustedCertificatePlatformState.APPLYING);
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(aResponse().withStatus(500)));

        // when
        List<TrustedCertificateListDto> listed = listAll();

        // then
        assertThat(listed)
                .singleElement()
                .satisfies(item -> assertThat(item.getPlatformState())
                        .isEqualTo(TrustedCertificatePlatformState.APPLYING));
    }

    @Test
    void deletesTheRemovedRow_whenListingARemovalThePlatformConfirmed() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate removing = persistPlatformRowPendingRemoval(ca);
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(okJson("[]")));

        // when
        List<TrustedCertificateListDto> listed = listAll();

        // then
        assertThat(listed).isEmpty();
        assertThat(trustedCertificateRepository.findById(removing.getUuid())).isEmpty();
    }

    @Test
    void reportsTheManagedPlatform_whenReadingThePlatformTrust() {
        // given — the test configuration manages platform trust through provisioning

        // when
        TrustedCertificatePlatformDto platform = trustedCertificateService.getPlatformTrust();

        // then
        assertThat(platform.isManaged()).isTrue();
        assertThat(platform.getSource()).isEqualTo(TrustedCertificatePlatformSource.PROVISIONING);
        assertThat(platform.getCertificates()).isEmpty();
        assertThat(platform.getSync().isInitialImportDone()).isFalse();
    }

    @Test
    void clearsTheRemoval_whenListingARowThatKeptValidationAndLeftThePlatform() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate row = persistBothPurposesRow(ca);
        writer.setPurposes(row.getUuid(), true, false);
        writer.recordObserved(row.getUuid(), TrustedCertificatePlatformState.REMOVING, null, OffsetDateTime.now());
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(okJson("[]")));

        // when
        List<TrustedCertificateListDto> listed = listAll();

        // then
        assertThat(listed).singleElement().satisfies(item -> {
            assertThat(item.getPurposes()).containsExactly(TrustedCertificatePurpose.VALIDATION);
            assertThat(item.getPlatformState()).isNull();
        });
        assertThat(trustedCertificateRepository.findById(row.getUuid()).orElseThrow().isPlatformRemovalPending())
                .isFalse();
    }

    @Test
    void dropsOnlyValidation_whenUpdatingToPlatformOnly() throws Exception {
        // given
        enableValidationWithExpiringThreshold(30);
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate row = persistBothPurposesRow(ca);
        clearInvocations(validationProducer);

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService
                .updateTrustedCertificates(anUpdateRequest(row, EnumSet.of(TrustedCertificatePurpose.PLATFORM)));

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> assertThat(item.isSuccess()).isTrue());
        TrustedCertificate updated = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(updated.isValidation()).isFalse();
        assertThat(updated.isPlatform()).isTrue();
        assertThat(updated.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.APPLIED);
        assertThat(x509CertificateRepository.findByUuid(ca.getUuid()).orElseThrow().getTrustedCa()).isFalse();
        verify(validationProducer).produceMessage(argThat(message -> message.getUuids().contains(ca.getUuid())));
        wireMockServer.verify(0, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
    }

    @Test
    void startsThePlatformRemoval_whenUpdatingToValidationOnly() throws Exception {
        // given
        stubDelete(PLATFORM_UUID);
        stubApplyStartsADeployment();
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate row = persistBothPurposesRow(ca);

        // when
        trustedCertificateService
                .updateTrustedCertificates(anUpdateRequest(row, EnumSet.of(TrustedCertificatePurpose.VALIDATION)));

        // then
        TrustedCertificate updated = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(updated.isValidation()).isTrue();
        assertThat(updated.isPlatform()).isFalse();
        assertThat(updated.isPlatformRemovalPending()).isTrue();
        assertThat(updated.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVING);
        wireMockServer
                .verify(1, deleteRequestedFor(urlPathEqualTo(BASE_PATH + "/" + PLATFORM_UUID))
                        .withQueryParam("deferApply", equalTo("true")));
        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
    }

    @Test
    void deploysTheCertificate_whenUpdatingToAddThePlatform() throws Exception {
        // given
        stubCreate(PLATFORM_UUID);
        stubApplyStartsADeployment();
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        Certificate ca = persistValidationRow(generated);
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(ca.getUuid()).orElseThrow();

        // when
        trustedCertificateService
                .updateTrustedCertificates(anUpdateRequest(row, EnumSet.allOf(TrustedCertificatePurpose.class)));

        // then
        TrustedCertificate updated = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(updated.isPlatform()).isTrue();
        assertThat(updated.getPlatformUuid()).isEqualTo(PLATFORM_UUID);
        assertThat(updated.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.APPLYING);
        assertThat(sentCertificates()).containsExactly(generated);
        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
    }

    @Test
    void refusesToAddAPurpose_whenTheCertificateIsArchived() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate platformOnly = persistPlatformRow(ca, TrustedCertificatePlatformState.APPLIED);
        archive(ca);

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService
                .updateTrustedCertificates(
                        anUpdateRequest(platformOnly, EnumSet.allOf(TrustedCertificatePurpose.class)));

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isFalse();
            assertThat(item.getMessage()).isEqualTo("Certificate is archived");
        });
        assertThat(trustedCertificateRepository.findById(platformOnly.getUuid()).orElseThrow().isValidation())
                .isFalse();
    }

    @Test
    void failsTheItem_whenUpdatingAnUnknownTrustedCertificate() {
        // given
        String unknownUuid = UUID.randomUUID().toString();
        TrustedCertificateUpdateRequestDto request = new TrustedCertificateUpdateRequestDto();
        request.setUuids(List.of(unknownUuid));
        request.setPurposes(EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.updateTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.getReference()).isEqualTo(unknownUuid);
            assertThat(item.isSuccess()).isFalse();
            assertThat(item.getMessage()).isEqualTo("Trusted certificate not found");
        });
    }

    @Test
    void deletesTheRowAtOnce_whenRemovingAValidationOnlyRow() throws Exception {
        // given
        Certificate ca = persistValidationRow(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(ca.getUuid()).orElseThrow();

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService
                .removeTrustedCertificates(aRemoveRequest(row));

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> assertThat(item.isSuccess()).isTrue());
        assertThat(trustedCertificateRepository.findById(row.getUuid())).isEmpty();
        assertThat(x509CertificateRepository.findByUuid(ca.getUuid()).orElseThrow().getTrustedCa()).isFalse();
    }

    @Test
    void keepsTheRowRemoving_whenRemovingAPlatformRow() throws Exception {
        // given
        stubDelete(PLATFORM_UUID);
        stubApplyStartsADeployment();
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate row = persistPlatformRow(ca, TrustedCertificatePlatformState.APPLIED);

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService
                .removeTrustedCertificates(aRemoveRequest(row));

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> assertThat(item.isSuccess()).isTrue());
        TrustedCertificate removing = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(removing.isValidation()).isFalse();
        assertThat(removing.isPlatform()).isFalse();
        assertThat(removing.isPlatformRemovalPending()).isTrue();
        assertThat(removing.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVING);
        wireMockServer.verify(1, deleteRequestedFor(urlPathEqualTo(BASE_PATH + "/" + PLATFORM_UUID)));
        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
    }

    @Test
    void deletesTheRow_whenRemovingAnArchivedTrustedCertificate() throws Exception {
        // given
        Certificate ca = persistValidationRow(generateRootCa(Validity.TEN_YEARS));
        archive(ca);
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(ca.getUuid()).orElseThrow();

        // when
        trustedCertificateService.removeTrustedCertificates(aRemoveRequest(row));

        // then
        assertThat(trustedCertificateRepository.findById(row.getUuid())).isEmpty();
        assertThat(x509CertificateRepository.findByUuid(ca.getUuid()).orElseThrow().getTrustedCa()).isFalse();
    }

    @Test
    void failsTheItem_whenRemovingAnUnknownTrustedCertificate() {
        // given
        String unknownUuid = UUID.randomUUID().toString();
        TrustedCertificateRemoveRequestDto request = new TrustedCertificateRemoveRequestDto();
        request.setUuids(List.of(unknownUuid));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.removeTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isFalse();
            assertThat(item.getMessage()).isEqualTo("Trusted certificate not found");
        });
    }

    @Test
    void recreatesTheMissingCertificate_whenReapplying() throws Exception {
        // given
        String recreatedPlatformUuid = "p2";
        stubCreate(recreatedPlatformUuid);
        stubApplyStartsADeployment();
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(okJson("[]")));
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        Certificate ca = certificateUploader.upload(generated);
        TrustedCertificate missing = persistPlatformRow(ca, TrustedCertificatePlatformState.MISSING);

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService
                .applyTrustedCertificates(new TrustedCertificateApplyRequestDto());

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.getReference()).isEqualTo(missing.getUuid().toString());
            assertThat(item.isSuccess()).isTrue();
        });
        TrustedCertificate reapplied = trustedCertificateRepository.findById(missing.getUuid()).orElseThrow();
        assertThat(reapplied.getPlatformUuid()).isEqualTo(recreatedPlatformUuid);
        assertThat(reapplied.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.APPLYING);
        assertThat(sentCertificates()).containsExactly(generated);
        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
    }

    @Test
    void appliesWithoutRecreating_whenReapplyingAFailedRemoval() throws Exception {
        // given
        stubDelete(PLATFORM_UUID);
        stubApplyStartsADeployment();
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        Certificate ca = certificateUploader.upload(generated);
        TrustedCertificate removal = persistPlatformRowPendingRemoval(ca);
        writer
                .recordObserved(removal.getUuid(), TrustedCertificatePlatformState.REMOVAL_FAILED,
                        "The platform removal failed", OffsetDateTime.now());
        stubList(generated, PLATFORM_UUID, "removalFailed");

        // when
        trustedCertificateService.applyTrustedCertificates(new TrustedCertificateApplyRequestDto());

        // then
        wireMockServer.verify(0, postRequestedFor(urlPathEqualTo(BASE_PATH)));
        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
        TrustedCertificate reapplied = trustedCertificateRepository.findById(removal.getUuid()).orElseThrow();
        assertThat(reapplied.isPlatformRemovalPending()).isTrue();
        assertThat(reapplied.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVING);
    }

    @Test
    void leavesAnAppliedRowAlone_whenReapplyingEverythingThatNeedsIt() throws Exception {
        // given
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        Certificate ca = certificateUploader.upload(generated);
        persistPlatformRow(ca, TrustedCertificatePlatformState.APPLIED);
        stubList(generated, PLATFORM_UUID, "applied");

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService
                .applyTrustedCertificates(new TrustedCertificateApplyRequestDto());

        // then
        assertThat(result.getItems()).isEmpty();
        wireMockServer.verify(0, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
    }

    @Test
    void marksTheRemovalFailed_whenTheApplyOfARemovalFails() throws Exception {
        // given
        stubDelete(PLATFORM_UUID);
        stubApply(500);
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate row = persistPlatformRow(ca, TrustedCertificatePlatformState.APPLIED);

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService
                .removeTrustedCertificates(aRemoveRequest(row));

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isTrue();
            assertThat(item.getMessage()).isEqualTo("The platform did not apply the change");
        });
        TrustedCertificate removal = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(removal.isPlatformRemovalPending()).isTrue();
        assertThat(removal.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVAL_FAILED);
        assertThat(removal.getPlatformStateMessage()).isEqualTo("The platform removal failed");
    }

    @Test
    void reportsTheChangeAsNotApplied_whenTheApplyOfAnAddFails() throws Exception {
        // given
        stubCreate(PLATFORM_UUID);
        stubApply(500);
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificateAddRequestDto request = anAddRequest(List.of(ca.getUuid().toString()),
                EnumSet.of(TrustedCertificatePurpose.PLATFORM));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isTrue();
            assertThat(item.getMessage()).isEqualTo("The platform did not apply the change");
        });
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(ca.getUuid()).orElseThrow();
        assertThat(row.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.PENDING);
    }

    @Test
    void settlesAPendingRemoval_whenListingItInAStateThatIsNotRemoving() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate removal = persistPlatformRowPendingRemoval(ca);
        writer.recordObserved(removal.getUuid(), TrustedCertificatePlatformState.APPLIED, null, OffsetDateTime.now());
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(okJson("[]")));

        // when
        List<TrustedCertificateListDto> listed = listAll();

        // then
        assertThat(listed).isEmpty();
        assertThat(trustedCertificateRepository.findById(removal.getUuid())).isEmpty();
    }

    @Test
    void removesTheRowOnce_whenTheSameUuidIsSentInTwoLetterCases() throws Exception {
        // given
        Certificate ca = persistValidationRow(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate row = trustedCertificateRepository.findByCertificateUuid(ca.getUuid()).orElseThrow();
        String sameUuidInUpperCase = row.getUuid().toString().toUpperCase(Locale.ROOT);
        TrustedCertificateRemoveRequestDto request = new TrustedCertificateRemoveRequestDto();
        request.setUuids(List.of(row.getUuid().toString(), sameUuidInUpperCase));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.removeTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> assertThat(item.isSuccess()).isTrue());
        assertThat(trustedCertificateRepository.findById(row.getUuid())).isEmpty();
    }

    @Test
    void failsOnlyTheCertificateWithoutContent_whenAddingItForThePlatformWithAnother() throws Exception {
        // given
        stubCreate(PLATFORM_UUID);
        stubApplyStartsADeployment();
        X509CertificateEntity caWithoutContent = certificateRepository
                .saveAndFlush(aCertificate()
                        .withFingerprint(UUID.randomUUID().toString())
                        .withSubjectType(CertificateSubjectType.ROOT_CA)
                        .withNotAfter(Date.from(OffsetDateTime.now().plusYears(1).toInstant()))
                        .build());
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificateAddRequestDto request = anAddRequest(
                List.of(caWithoutContent.getUuid().toString(), ca.getUuid().toString()),
                EnumSet.of(TrustedCertificatePurpose.PLATFORM));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems())
                .extracting(TrustedCertificateBulkItemDto::isSuccess, TrustedCertificateBulkItemDto::getMessage)
                .containsExactly(tuple(false, "Certificate has no content"), tuple(true, null));
        assertThat(trustedCertificateRepository.findByCertificateUuid(caWithoutContent.getUuid())).isEmpty();
        wireMockServer.verify(1, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
    }

    @Test
    void holdsNoConnection_whenTheCreateOfAnAddedFileIsInFlight() throws Exception {
        // given
        wireMockServer
                .stubFor(post(urlPathEqualTo(BASE_PATH))
                        .willReturn(okJson("{\"uuid\":\"%s\"}".formatted(PLATFORM_UUID))
                                .withStatus(201)
                                .withFixedDelay(3000)));
        stubApplyStartsADeployment();
        TrustedCertificateAddRequestDto request = anAddRequest(fileOf(generateRootCa(Validity.TEN_YEARS)),
                EnumSet.of(TrustedCertificatePurpose.PLATFORM));
        HikariPoolMXBean pool = dataSource.unwrap(HikariDataSource.class).getHikariPoolMXBean();
        int activeBeforeTheRequest = pool.getActiveConnections();
        SecurityContext caller = SecurityContextHolder.getContext();
        ExecutorService requests = Executors.newSingleThreadExecutor();

        try {
            // when
            Future<TrustedCertificateBulkResultDto> add = requests.submit(() -> {
                SecurityContextHolder.setContext(caller);
                return trustedCertificateService.addTrustedCertificates(request);
            });
            awaitCreateRequest();
            int activeWhileTheCreateIsInFlight = pool.getActiveConnections();

            // then
            assertThat(activeWhileTheCreateIsInFlight).isEqualTo(activeBeforeTheRequest);
            assertThat(add.get(30, TimeUnit.SECONDS).getItems().getFirst().isSuccess()).isTrue();
        } finally {
            requests.shutdownNow();
        }
    }

    @Test
    void removesTheCertificateThePlatformHolds_whenItsCreateAnswerWasLost() throws Exception {
        // given
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        Certificate ca = certificateUploader.upload(generated);
        TrustedCertificate createAnswerLost = writer
                .insert(X509CertificateEntity.from(ca), false, true, TrustedCertificatePlatformState.FAILED);
        stubList(generated, PLATFORM_UUID, "pending");
        stubDelete(PLATFORM_UUID);
        stubApplyStartsADeployment();

        // when
        trustedCertificateService.removeTrustedCertificates(aRemoveRequest(createAnswerLost));

        // then
        wireMockServer.verify(1, deleteRequestedFor(urlPathEqualTo(BASE_PATH + "/" + PLATFORM_UUID)));
        TrustedCertificate removal = trustedCertificateRepository.findById(createAnswerLost.getUuid()).orElseThrow();
        assertThat(removal.isPlatformRemovalPending()).isTrue();
        assertThat(removal.getPlatformUuid()).isEqualTo(PLATFORM_UUID);
        assertThat(removal.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVING);
    }

    @Test
    void keepsTheRemovalToRetry_whenThePlatformCannotBeReadForACertificateWhoseCreateAnswerWasLost() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate createAnswerLost = writer
                .insert(X509CertificateEntity.from(ca), false, true, TrustedCertificatePlatformState.FAILED);
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(aResponse().withStatus(500)));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService
                .removeTrustedCertificates(aRemoveRequest(createAnswerLost));

        // then
        assertThat(result.getItems())
                .singleElement()
                .satisfies(item -> assertThat(item.getMessage()).isEqualTo("The platform removal failed"));
        TrustedCertificate removal = trustedCertificateRepository.findById(createAnswerLost.getUuid()).orElseThrow();
        assertThat(removal.isPlatformRemovalPending()).isTrue();
        assertThat(removal.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVAL_FAILED);
    }

    @Test
    void deletesTheRowAtOnce_whenThePlatformHoldsNothingForACertificateWhoseCreateFailed() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate createFailed = writer
                .insert(X509CertificateEntity.from(ca), false, true, TrustedCertificatePlatformState.FAILED);
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(okJson("[]")));

        // when
        trustedCertificateService.removeTrustedCertificates(aRemoveRequest(createFailed));

        // then
        assertThat(trustedCertificateRepository.findById(createFailed.getUuid())).isEmpty();
        wireMockServer.verify(0, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"applied", "removing"})
    void keepsTheRemovalFailed_whenAListStillShowsTheCertificate(String platformState) throws Exception {
        // given — the delete never reached the platform ("applied"), or the apply after it failed ("removing")
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        Certificate ca = certificateUploader.upload(generated);
        TrustedCertificate removal = persistPlatformRowPendingRemoval(ca);
        writer
                .recordObserved(removal.getUuid(), TrustedCertificatePlatformState.REMOVAL_FAILED,
                        "The platform removal failed", OffsetDateTime.now());
        stubList(generated, PLATFORM_UUID, platformState);

        // when
        listAll();

        // then
        TrustedCertificate stillFailed = trustedCertificateRepository.findById(removal.getUuid()).orElseThrow();
        assertThat(stillFailed.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVAL_FAILED);
        assertThat(stillFailed.getPlatformStateMessage()).isEqualTo("The platform removal failed");
    }

    @Test
    void recordsCoresMessage_whenThePlatformReportsAFailedDeployment() throws Exception {
        // given
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        Certificate ca = certificateUploader.upload(generated);
        TrustedCertificate row = persistPlatformRow(ca, TrustedCertificatePlatformState.APPLYING);
        stubList(generated, PLATFORM_UUID, "failed");

        // when
        listAll();

        // then
        TrustedCertificate failed = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(failed.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.FAILED);
        assertThat(failed.getPlatformStateMessage()).isEqualTo("The platform deployment failed");
    }

    @Test
    void marksTheRemovalFailed_whenThePlatformReportsAFailedRemoval() throws Exception {
        // given
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        Certificate ca = certificateUploader.upload(generated);
        TrustedCertificate removal = persistPlatformRowPendingRemoval(ca);
        stubList(generated, PLATFORM_UUID, "removalFailed");

        // when
        listAll();

        // then
        TrustedCertificate failed = trustedCertificateRepository.findById(removal.getUuid()).orElseThrow();
        assertThat(failed.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.REMOVAL_FAILED);
        assertThat(failed.getPlatformStateMessage()).isEqualTo("The platform removal failed");
    }

    @Test
    void leavesAPlatformRowItsState_whenThePlatformListsItAsBeingRemoved() throws Exception {
        // given — the platform's own removal of a certificate ILM still trusts it for is drift, not a removal state
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        Certificate ca = certificateUploader.upload(generated);
        TrustedCertificate row = persistPlatformRow(ca, TrustedCertificatePlatformState.APPLYING);
        stubList(generated, PLATFORM_UUID, "removing");

        // when
        listAll();

        // then
        assertThat(trustedCertificateRepository.findById(row.getUuid()).orElseThrow().getPlatformState())
                .isEqualTo(TrustedCertificatePlatformState.APPLYING);
    }

    @Test
    void keepsValidationTrust_whenAddingThePlatformBackToARowPendingRemoval() throws Exception {
        // given
        stubCreate(PLATFORM_UUID);
        stubApplyStartsADeployment();
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate row = persistBothPurposesRow(ca);
        writer.setPurposes(row.getUuid(), true, false);
        TrustedCertificateAddRequestDto request = anAddRequest(List.of(ca.getUuid().toString()),
                EnumSet.of(TrustedCertificatePurpose.PLATFORM));

        // when
        trustedCertificateService.addTrustedCertificates(request);

        // then
        TrustedCertificate restored = trustedCertificateRepository.findById(row.getUuid()).orElseThrow();
        assertThat(restored.isValidation()).isTrue();
        assertThat(restored.isPlatform()).isTrue();
        assertThat(restored.isPlatformRemovalPending()).isFalse();
        assertThat(x509CertificateRepository.findByUuid(ca.getUuid()).orElseThrow().getTrustedCa()).isTrue();
    }

    @Test
    void refusesTheCertificate_whenAddingValidationToARowPendingRemovalThatKeptIt() throws Exception {
        // given
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        TrustedCertificate row = persistBothPurposesRow(ca);
        writer.setPurposes(row.getUuid(), true, false);
        TrustedCertificateAddRequestDto request = anAddRequest(List.of(ca.getUuid().toString()),
                EnumSet.of(TrustedCertificatePurpose.VALIDATION));

        // when
        TrustedCertificateBulkResultDto result = trustedCertificateService.addTrustedCertificates(request);

        // then
        assertThat(result.getItems()).singleElement().satisfies(item -> {
            assertThat(item.isSuccess()).isFalse();
            assertThat(item.getMessage()).isEqualTo("Certificate is already trusted");
        });
        assertThat(trustedCertificateRepository.findById(row.getUuid()).orElseThrow().isPlatformRemovalPending())
                .isTrue();
    }

    @Test
    void findsWhatThePlatformLost_whenReapplyingAfterAnOutage() throws Exception {
        // given — an outage left the row of unknown state, and the platform no longer holds the certificate
        stubCreate("p2");
        stubApplyStartsADeployment();
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(okJson("[]")));
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        Certificate ca = certificateUploader.upload(generated);
        TrustedCertificate unknown = persistPlatformRow(ca, TrustedCertificatePlatformState.UNKNOWN);

        // when
        trustedCertificateService.applyTrustedCertificates(new TrustedCertificateApplyRequestDto());

        // then
        TrustedCertificate reapplied = trustedCertificateRepository.findById(unknown.getUuid()).orElseThrow();
        assertThat(reapplied.getPlatformUuid()).isEqualTo("p2");
        assertThat(reapplied.getPlatformState()).isEqualTo(TrustedCertificatePlatformState.APPLYING);
        assertThat(sentCertificates()).containsExactly(generated);
    }

    @Test
    void refusesTheReapply_whenThePlatformCannotBeListed() throws Exception {
        // given — the failed comparison leaves every platform row of unknown state
        stubCreate("p2");
        stubApplyStartsADeployment();
        wireMockServer.stubFor(get(urlPathEqualTo(BASE_PATH)).willReturn(aResponse().withStatus(503)));
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
        persistPlatformRow(ca, TrustedCertificatePlatformState.MISSING);

        // when
        ThrowingCallable reapply = () -> trustedCertificateService
                .applyTrustedCertificates(new TrustedCertificateApplyRequestDto());

        // then
        assertThatThrownBy(reapply)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("The platform could not be reached");
        wireMockServer.verify(0, postRequestedFor(urlPathEqualTo(BASE_PATH)));
        wireMockServer.verify(0, postRequestedFor(urlPathEqualTo(APPLY_PATH)));
    }

    @Test
    void recordsTheDeploymentInProgress_whenTheApplyStartsOne() throws Exception {
        // given
        stubCreate(PLATFORM_UUID);
        stubApplyStartsADeployment();
        Certificate ca = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));

        // when
        trustedCertificateService
                .addTrustedCertificates(
                        anAddRequest(List.of(ca.getUuid().toString()), EnumSet.of(TrustedCertificatePurpose.PLATFORM)));

        // then
        TrustedCertificateLastApplyDto lastApply = trustedCertificateService
                .getPlatformTrust()
                .getSync()
                .getLastApply();
        assertThat(lastApply.getDeploymentId()).isEqualTo("4512");
        assertThat(lastApply.getState()).isEqualTo(TrustedCertificateApplyState.IN_PROGRESS);
        assertThat(lastApply.getStartedAt()).isNotNull();
        assertThat(lastApply.getFinishedAt()).isNull();
    }

    @Test
    void refreshesTheLastDeployment_whenListingARowMidChange() throws Exception {
        // given
        X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
        Certificate ca = certificateUploader.upload(generated);
        persistPlatformRow(ca, TrustedCertificatePlatformState.APPLYING);
        stubList(generated, PLATFORM_UUID, "applied");
        wireMockServer
                .stubFor(get(urlPathEqualTo(APPLY_PATH))
                        .willReturn(okJson("{\"deploymentId\":4512,\"state\":\"Deployed\","
                                + "\"startedAt\":\"2026-11-30T10:00:00Z\",\"finishedAt\":\"2026-11-30T10:02:00Z\"}")));

        // when
        listAll();

        // then
        assertThat(trustedCertificateService.getPlatformTrust().getSync().getLastApply().getState())
                .isEqualTo(TrustedCertificateApplyState.SUCCEEDED);
    }

    // ── PagedList ─────────────────────────────────────────────────────────────
    @Nested
    class PagedList {

        @Test
        void returnsTheRequestedPage_whenListing() throws Exception {
            // given
            for (String name : List.of("Alpha CA", "Bravo CA", "Charlie CA")) {
                persistValidationRow(generateRootCaNamed(name, Validity.TEN_YEARS));
            }
            SearchRequestDto secondPageOfTwo = aSearchRequest().withItemsPerPage(2).withPageNumber(2).build();

            // when
            PaginationResponseDto<TrustedCertificateListDto> page = trustedCertificateService
                    .listTrustedCertificates(secondPageOfTwo, SecurityFilter.create());

            // then
            assertThat(page.getItems())
                    .extracting(TrustedCertificateListDto::getSubject)
                    .containsExactly("CN=Charlie CA");
            assertThat(page.getTotalItems()).isEqualTo(3);
            assertThat(page.getTotalPages()).isEqualTo(2);
        }

        @Test
        void leavesTheCertificateContentOut_whenListing() throws Exception {
            // given
            persistValidationRow(generateRootCa(Validity.TEN_YEARS));

            // when
            List<TrustedCertificateListDto> listed = listAll();

            // then
            assertThat(listed)
                    .singleElement()
                    .satisfies(item -> assertThat(item.getClass()).isEqualTo(TrustedCertificateListDto.class));
        }

        @Test
        void sortsBySubjectAscending_whenTheRequestNamesNoOrder() throws Exception {
            // given
            for (String name : List.of("Charlie CA", "Alpha CA", "Bravo CA")) {
                persistValidationRow(generateRootCaNamed(name, Validity.TEN_YEARS));
            }

            // when
            List<TrustedCertificateListDto> listed = listAll();

            // then
            assertThat(listed)
                    .extracting(TrustedCertificateListDto::getSubject)
                    .containsExactly("CN=Alpha CA", "CN=Bravo CA", "CN=Charlie CA");
        }

        @Test
        void sortsByExpiryDescending_whenTheRequestAsksForIt() throws Exception {
            // given
            Certificate soon = persistValidationRow(generateRootCaNamed("Alpha CA", Validity.TEN_DAYS));
            Certificate late = persistValidationRow(generateRootCaNamed("Bravo CA", Validity.TEN_YEARS));
            SearchRequestDto latestFirst = sortedBy("TRUSTED_CERTIFICATE_EXPIRES", SortDirection.DESC);

            // when
            List<TrustedCertificateListDto> listed = list(latestFirst);

            // then
            assertThat(listed)
                    .extracting(TrustedCertificateListDto::getCertificateUuid)
                    .containsExactly(late.getUuid().toString(), soon.getUuid().toString());
        }

        @Test
        void refusesTheOrder_whenTheFieldIsNotSortable() throws Exception {
            // given
            persistValidationRow(generateRootCa(Validity.TEN_YEARS));
            SearchRequestDto byFingerprint = sortedBy("TRUSTED_CERTIFICATE_FINGERPRINT", SortDirection.ASC);

            // when
            ThrowingCallable listing = () -> list(byFingerprint);

            // then
            assertThatThrownBy(listing).isInstanceOf(ValidationException.class);
        }

        @Test
        void refusesTheFilter_whenItNamesNoFieldSource() {
            // given
            SearchRequestDto withoutSource = SearchRequestDtoBuilder.all();
            withoutSource
                    .setFilters(List
                            .of(new SearchFilterRequestDto(null, FilterField.TRUSTED_CERTIFICATE_SUBJECT_DN.name(),
                                    FilterConditionOperator.EQUALS, "CN=Root")));

            // when
            ThrowingCallable listing = () -> list(withoutSource);

            // then
            assertThatThrownBy(listing).isInstanceOf(ValidationException.class);
        }

        @Test
        void filtersBySubject_whenListing() throws Exception {
            // given
            Certificate alpha = persistValidationRow(generateRootCaNamed("Alpha CA", Validity.TEN_YEARS));
            persistValidationRow(generateRootCaNamed("Bravo CA", Validity.TEN_YEARS));

            // when
            List<TrustedCertificateListDto> listed = listFiltered("TRUSTED_CERTIFICATE_SUBJECT_DN",
                    FilterConditionOperator.CONTAINS, "Alpha");

            // then
            assertThat(listed)
                    .extracting(TrustedCertificateListDto::getCertificateUuid)
                    .containsExactly(alpha.getUuid().toString());
        }

        @Test
        void filtersByIssuer_whenListing() throws Exception {
            // given — a root CA is its own issuer
            persistValidationRow(generateRootCaNamed("Alpha CA", Validity.TEN_YEARS));
            Certificate bravo = persistValidationRow(generateRootCaNamed("Bravo CA", Validity.TEN_YEARS));

            // when
            List<TrustedCertificateListDto> listed = listFiltered("TRUSTED_CERTIFICATE_ISSUER_DN",
                    FilterConditionOperator.EQUALS, "CN=Bravo CA");

            // then
            assertThat(listed)
                    .extracting(TrustedCertificateListDto::getCertificateUuid)
                    .containsExactly(bravo.getUuid().toString());
        }

        @Test
        void filtersBySerialNumber_whenListing() throws Exception {
            // given
            Certificate wanted = persistValidationRow(generateRootCa(Validity.TEN_YEARS));
            persistValidationRow(generateRootCa(Validity.TEN_YEARS));
            String serialNumber = X509CertificateEntity.from(wanted).getSerialNumber();

            // when
            List<TrustedCertificateListDto> listed = listFiltered("TRUSTED_CERTIFICATE_SERIAL_NUMBER",
                    FilterConditionOperator.EQUALS, serialNumber);

            // then
            assertThat(listed)
                    .extracting(TrustedCertificateListDto::getCertificateUuid)
                    .containsExactly(wanted.getUuid().toString());
        }

        @Test
        void filtersByFingerprint_whenListing() throws Exception {
            // given
            Certificate wanted = persistValidationRow(generateRootCa(Validity.TEN_YEARS));
            persistValidationRow(generateRootCa(Validity.TEN_YEARS));

            // when
            List<TrustedCertificateListDto> listed = listFiltered("TRUSTED_CERTIFICATE_FINGERPRINT",
                    FilterConditionOperator.EQUALS, wanted.getFingerprint());

            // then
            assertThat(listed)
                    .extracting(TrustedCertificateListDto::getCertificateUuid)
                    .containsExactly(wanted.getUuid().toString());
        }

        @Test
        void filtersByPurpose_whenListing() throws Exception {
            // given
            persistValidationRow(generateRootCa(Validity.TEN_YEARS));
            Certificate forThePlatform = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
            persistPlatformRow(forThePlatform, TrustedCertificatePlatformState.APPLIED);

            // when
            List<TrustedCertificateListDto> listed = listFiltered("TRUSTED_CERTIFICATE_PURPOSE",
                    FilterConditionOperator.EQUALS,
                    (Serializable) List.of(TrustedCertificatePurpose.PLATFORM.getCode()));

            // then
            assertThat(listed)
                    .extracting(TrustedCertificateListDto::getCertificateUuid)
                    .containsExactly(forThePlatform.getUuid().toString());
        }

        @Test
        void excludesAPurpose_whenListing() throws Exception {
            // given
            Certificate validationOnly = persistValidationRow(generateRootCa(Validity.TEN_YEARS));
            Certificate forThePlatform = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
            persistPlatformRow(forThePlatform, TrustedCertificatePlatformState.APPLIED);

            // when
            List<TrustedCertificateListDto> listed = listFiltered("TRUSTED_CERTIFICATE_PURPOSE",
                    FilterConditionOperator.NOT_EQUALS,
                    (Serializable) List.of(TrustedCertificatePurpose.PLATFORM.getCode()));

            // then
            assertThat(listed)
                    .extracting(TrustedCertificateListDto::getCertificateUuid)
                    .containsExactly(validationOnly.getUuid().toString());
        }

        @Test
        void filtersByPlatformState_whenListing() throws Exception {
            // given
            Certificate applied = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
            persistPlatformRow(applied, TrustedCertificatePlatformState.APPLIED);
            Certificate failed = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
            persistPlatformRow(failed, TrustedCertificatePlatformState.FAILED);

            // when
            List<TrustedCertificateListDto> listed = listFiltered("TRUSTED_CERTIFICATE_PLATFORM_STATE",
                    FilterConditionOperator.EQUALS,
                    (Serializable) List.of(TrustedCertificatePlatformState.FAILED.getCode()));

            // then
            assertThat(listed)
                    .extracting(TrustedCertificateListDto::getCertificateUuid)
                    .containsExactly(failed.getUuid().toString());
        }

        @Test
        void filtersByArchived_whenListing() throws Exception {
            // given
            Certificate archived = persistValidationRow(generateRootCa(Validity.TEN_YEARS));
            archive(archived);
            persistValidationRow(generateRootCa(Validity.TEN_YEARS));

            // when
            List<TrustedCertificateListDto> listed = listFiltered("TRUSTED_CERTIFICATE_ARCHIVED",
                    FilterConditionOperator.EQUALS, true);

            // then
            assertThat(listed)
                    .extracting(TrustedCertificateListDto::getCertificateUuid)
                    .containsExactly(archived.getUuid().toString());
        }

        @Test
        void filtersByExpiryInTheNextDays_whenListing() throws Exception {
            // given
            Certificate inTenDays = persistValidationRow(generateRootCa(Validity.TEN_DAYS));
            persistValidationRow(generateRootCa(Validity.NINETY_DAYS));

            // when
            List<TrustedCertificateListDto> listed = listFiltered("TRUSTED_CERTIFICATE_EXPIRES",
                    FilterConditionOperator.IN_NEXT, "P30D");

            // then
            assertThat(listed)
                    .extracting(TrustedCertificateListDto::getCertificateUuid)
                    .containsExactly(inTenDays.getUuid().toString());
        }

        @Test
        void filtersByExpiryInThePastDays_whenListing() throws Exception {
            // given
            Certificate expired = persistValidationRow(generateRootCa(Validity.EXPIRED_YESTERDAY));
            persistValidationRow(generateRootCa(Validity.TEN_YEARS));

            // when
            List<TrustedCertificateListDto> listed = listFiltered("TRUSTED_CERTIFICATE_EXPIRES",
                    FilterConditionOperator.IN_PAST, "P30D");

            // then
            assertThat(listed)
                    .extracting(TrustedCertificateListDto::getCertificateUuid)
                    .containsExactly(expired.getUuid().toString());
        }

        @Test
        void refreshesARowOutsideThePage_whenListing() throws Exception {
            // given — the applying row sorts last, so the first page of one does not hold it
            persistValidationRow(generateRootCaNamed("Alpha CA", Validity.TEN_YEARS));
            X509Certificate generated = generateRootCaNamed("Zulu CA", Validity.TEN_YEARS);
            Certificate ca = certificateUploader.upload(generated);
            TrustedCertificate applying = persistPlatformRow(ca, TrustedCertificatePlatformState.APPLYING);
            stubList(generated, PLATFORM_UUID, "applied");
            SearchRequestDto firstPageOfOne = aSearchRequest().withItemsPerPage(1).build();

            // when
            trustedCertificateService.listTrustedCertificates(firstPageOfOne, SecurityFilter.create());

            // then
            assertThat(trustedCertificateRepository.findById(applying.getUuid()).orElseThrow().getPlatformState())
                    .isEqualTo(TrustedCertificatePlatformState.APPLIED);
        }

        @Test
        void publishesTheListFields_whenAskedForTheSearchableFields() {
            // given — the trusted certificate property fields

            // when
            List<SearchFieldDataByGroupDto> groups = trustedCertificateService.getSearchableFieldInformation();

            // then
            List<SearchFieldDataDto> fields = groups
                    .stream()
                    .filter(group -> group.getFilterFieldSource() == FilterFieldSource.PROPERTY)
                    .flatMap(group -> group.getSearchFieldData().stream())
                    .toList();
            assertThat(fields)
                    .extracting(SearchFieldDataDto::getFieldIdentifier)
                    .containsExactlyInAnyOrder("TRUSTED_CERTIFICATE_SUBJECT_DN", "TRUSTED_CERTIFICATE_ISSUER_DN",
                            "TRUSTED_CERTIFICATE_SERIAL_NUMBER", "TRUSTED_CERTIFICATE_FINGERPRINT",
                            "TRUSTED_CERTIFICATE_PURPOSE", "TRUSTED_CERTIFICATE_PLATFORM_STATE",
                            "TRUSTED_CERTIFICATE_ARCHIVED", "TRUSTED_CERTIFICATE_EXPIRES");
            assertThat(fields)
                    .filteredOn(field -> Boolean.TRUE.equals(field.getSortable()))
                    .extracting(SearchFieldDataDto::getFieldIdentifier)
                    .containsExactlyInAnyOrder("TRUSTED_CERTIFICATE_SUBJECT_DN", "TRUSTED_CERTIFICATE_ISSUER_DN",
                            "TRUSTED_CERTIFICATE_SERIAL_NUMBER", "TRUSTED_CERTIFICATE_EXPIRES");
        }

        @Test
        void findsCertificatesTrustedForAPurpose_whenTheInventoryIsFilteredByTrust() throws Exception {
            // given
            persistValidationRow(generateRootCa(Validity.TEN_YEARS));
            Certificate forThePlatform = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
            persistPlatformRow(forThePlatform, TrustedCertificatePlatformState.APPLIED);
            certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));

            // when
            List<String> found = inventoryFilteredByTrust(FilterConditionOperator.EQUALS,
                    (Serializable) List.of(TrustedCertificatePurpose.PLATFORM.getCode()));

            // then
            assertThat(found).containsExactly(forThePlatform.getUuid().toString());
        }

        @Test
        void findsCertificatesNotTrustedForAPurpose_whenTheInventoryIsFilteredByTrust() throws Exception {
            // given
            Certificate validationOnly = persistValidationRow(generateRootCa(Validity.TEN_YEARS));
            Certificate forThePlatform = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
            persistPlatformRow(forThePlatform, TrustedCertificatePlatformState.APPLIED);
            Certificate untrusted = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));

            // when
            List<String> found = inventoryFilteredByTrust(FilterConditionOperator.NOT_EQUALS,
                    (Serializable) List.of(TrustedCertificatePurpose.PLATFORM.getCode()));

            // then
            assertThat(found)
                    .containsExactlyInAnyOrder(validationOnly.getUuid().toString(), untrusted.getUuid().toString());
        }

        @Test
        void findsCertificatesTrustedForAnyPurpose_whenTheInventoryIsFilteredByTrust() throws Exception {
            // given
            Certificate validationOnly = persistValidationRow(generateRootCa(Validity.TEN_YEARS));
            Certificate forThePlatform = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
            persistPlatformRow(forThePlatform, TrustedCertificatePlatformState.APPLIED);
            Certificate beingRemoved = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
            persistPlatformRowPendingRemoval(beingRemoved);
            certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));

            // when
            List<String> found = inventoryFilteredByTrust(FilterConditionOperator.NOT_EMPTY, null);

            // then
            assertThat(found)
                    .containsExactlyInAnyOrder(validationOnly.getUuid().toString(),
                            forThePlatform.getUuid().toString());
        }

        @Test
        void findsUntrustedCertificatesAndPendingRemovals_whenTheInventoryIsFilteredByNoTrust() throws Exception {
            // given — a row whose platform removal is pending keeps no purpose, so Add still offers its certificate
            persistValidationRow(generateRootCa(Validity.TEN_YEARS));
            Certificate beingRemoved = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));
            persistPlatformRowPendingRemoval(beingRemoved);
            Certificate untrusted = certificateUploader.upload(generateRootCa(Validity.TEN_YEARS));

            // when
            List<String> found = inventoryFilteredByTrust(FilterConditionOperator.EMPTY, null);

            // then
            assertThat(found)
                    .containsExactlyInAnyOrder(beingRemoved.getUuid().toString(), untrusted.getUuid().toString());
        }
    }

    // ── InventoryTrustByFingerprint ───────────────────────────────────────────
    /**
     * The lookup behind the deployment bundle's inventory links, which a Spring test cannot reach through the service:
     * every Spring test manages platform trust, so the bundle is empty. Each test looks the certificate up by the
     * fingerprint the bundle computes from the parsed certificate.
     */
    @Nested
    class InventoryTrustByFingerprint {

        @Test
        void findsNothing_whenNoInventoryCertificateHasTheFingerprint() throws Exception {
            // given
            String notInInventory = CertificateUtil.getThumbprint(generateRootCa(Validity.TEN_YEARS));

            // when
            List<InventoryTrustMatch> found = trustedCertificateRepository
                    .findInventoryTrustByFingerprintIn(List.of(notInInventory));

            // then
            assertThat(found).isEmpty();
        }

        @Test
        void findsTheCertificateNotTrustedForValidation_whenItHasNoTrustedCertificateRow() throws Exception {
            // given
            X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
            String bundleFingerprint = CertificateUtil.getThumbprint(generated);
            Certificate untrusted = certificateUploader.upload(generated);

            // when
            List<InventoryTrustMatch> found = trustedCertificateRepository
                    .findInventoryTrustByFingerprintIn(List.of(bundleFingerprint));

            // then
            assertThat(found).containsExactly(new InventoryTrustMatch(bundleFingerprint, untrusted.getUuid(), false));
        }

        @Test
        void findsTheCertificateNotTrustedForValidation_whenItIsTrustedForThePlatformOnly() throws Exception {
            // given
            X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
            String bundleFingerprint = CertificateUtil.getThumbprint(generated);
            Certificate platformOnly = certificateUploader.upload(generated);
            persistPlatformRow(platformOnly, TrustedCertificatePlatformState.APPLIED);

            // when
            List<InventoryTrustMatch> found = trustedCertificateRepository
                    .findInventoryTrustByFingerprintIn(List.of(bundleFingerprint));

            // then
            assertThat(found)
                    .containsExactly(new InventoryTrustMatch(bundleFingerprint, platformOnly.getUuid(), false));
        }

        @Test
        void findsTheCertificateTrustedForValidation_whenItsRowHasTheValidationPurpose() throws Exception {
            // given
            X509Certificate generated = generateRootCa(Validity.TEN_YEARS);
            String bundleFingerprint = CertificateUtil.getThumbprint(generated);
            Certificate validationTrusted = persistValidationRow(generated);

            // when
            List<InventoryTrustMatch> found = trustedCertificateRepository
                    .findInventoryTrustByFingerprintIn(List.of(bundleFingerprint));

            // then
            assertThat(found)
                    .containsExactly(new InventoryTrustMatch(bundleFingerprint, validationTrusted.getUuid(), true));
        }

        @Test
        void findsOnlyTheInventoryCertificates_whenSomeFingerprintsAreNotInTheInventory() throws Exception {
            // given
            X509Certificate first = generateRootCa(Validity.TEN_YEARS);
            X509Certificate second = generateRootCa(Validity.TEN_YEARS);
            Certificate firstInInventory = certificateUploader.upload(first);
            Certificate secondInInventory = persistValidationRow(second);
            String notInInventory = CertificateUtil.getThumbprint(generateRootCa(Validity.TEN_YEARS));

            // when
            List<InventoryTrustMatch> found = trustedCertificateRepository
                    .findInventoryTrustByFingerprintIn(List
                            .of(CertificateUtil.getThumbprint(first), CertificateUtil.getThumbprint(second),
                                    notInInventory));

            // then
            assertThat(found)
                    .extracting(InventoryTrustMatch::certificateUuid)
                    .containsExactlyInAnyOrder(firstInInventory.getUuid(), secondInInventory.getUuid());
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private List<TrustedCertificateListDto> listAll() {
        return list(SearchRequestDtoBuilder.all());
    }

    private List<TrustedCertificateListDto> list(SearchRequestDto request) {
        return trustedCertificateService.listTrustedCertificates(request, SecurityFilter.create()).getItems();
    }

    private List<TrustedCertificateListDto> listFiltered(String fieldIdentifier, FilterConditionOperator condition,
            Serializable value) {
        return list(
                aSearchRequest().withItemsPerPage(1000).withPropertyFilter(fieldIdentifier, condition, value).build());
    }

    private List<String> inventoryFilteredByTrust(FilterConditionOperator condition, Serializable value) {
        CertificateSearchRequestDto request = new CertificateSearchRequestDto();
        request.setItemsPerPage(100);
        request
                .setFilters(List
                        .of(new SearchFilterRequestDto(FilterFieldSource.PROPERTY, "TRUSTED_FOR", condition, value)));
        CertificateResponseDto found = certificateService.listCertificates(SecurityFilter.create(), request);
        return found.getCertificates().stream().map(CertificateDto::getUuid).toList();
    }

    private static SearchRequestDto sortedBy(String fieldIdentifier, SortDirection direction) {
        SearchRequestDto request = SearchRequestDtoBuilder.all();
        request.setSort(new SearchSortRequestDto(FilterFieldSource.PROPERTY, fieldIdentifier, direction));
        return request;
    }

    private static X509Certificate generateRootCaNamed(String commonName, Validity validity) throws Exception {
        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS);
        return CertificateGeneratorHelper
                .generateCACertificate(null, "CN=" + commonName, Date.from(now.minusYears(1).toInstant()),
                        Date.from(now.plusDays(validity.daysFromNow).toInstant()));
    }

    private enum Validity {
        EXPIRED_YESTERDAY(-1),
        TEN_DAYS(10),
        NINETY_DAYS(90),
        TEN_YEARS(3650);

        private final long daysFromNow;

        Validity(long daysFromNow) {
            this.daysFromNow = daysFromNow;
        }
    }

    private static X509Certificate generateRootCa(Validity validity) throws Exception {
        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS);
        return CertificateGeneratorHelper
                .generateCACertificate(null, "CN=Trusted CA " + UUID.randomUUID(),
                        Date.from(now.minusYears(1).toInstant()),
                        Date.from(now.plusDays(validity.daysFromNow).toInstant()));
    }

    private static X509Certificate generateEndEntity() throws Exception {
        var caKeyPair = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        X509Certificate issuer = CertificateGeneratorHelper.generateCACertificate(caKeyPair, "CN=Issuing CA");
        var leafKeyPair = CertificateGeneratorHelper.generateKeyPair(KeyAlgorithm.RSA, null);
        return CertificateGeneratorHelper
                .generateEndEntityCertificate(caKeyPair, issuer, leafKeyPair, "CN=leaf.example.com", null);
    }

    private static String pemOf(X509Certificate certificate) throws Exception {
        String body = Base64
                .getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(certificate.getEncoded());
        return "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n";
    }

    private static byte[] pkcs7Of(X509Certificate... certificates) throws Exception {
        return CertificateFactory.getInstance("X.509").generateCertPath(List.of(certificates)).getEncoded("PKCS7");
    }

    private static byte[] oneAfterAnother(byte[] first, byte[] second) {
        byte[] both = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, both, first.length, second.length);
        return both;
    }

    private static UploadedFile fileOf(X509Certificate certificate) throws Exception {
        return new UploadedFile(certificate.getEncoded());
    }

    private static TrustedCertificateAddRequestDto anAddRequest(List<String> certificateUuids,
            Set<TrustedCertificatePurpose> purposes) {
        TrustedCertificateAddRequestDto request = new TrustedCertificateAddRequestDto();
        request.setCertificateUuids(certificateUuids);
        request.setPurposes(purposes);
        return request;
    }

    private static TrustedCertificateAddRequestDto anAddRequest(UploadedFile certificateContent,
            Set<TrustedCertificatePurpose> purposes) {
        TrustedCertificateAddRequestDto request = new TrustedCertificateAddRequestDto();
        request.setCertificateContent(certificateContent);
        request.setPurposes(purposes);
        return request;
    }

    private Certificate persistValidationRow(X509Certificate generated) throws Exception {
        Certificate certificate = certificateUploader.upload(generated);
        writer.insert(X509CertificateEntity.from(certificate), true, false, null);
        return certificate;
    }

    private TrustedCertificate persistPlatformRow(Certificate certificate, TrustedCertificatePlatformState state) {
        TrustedCertificate row = writer.insert(X509CertificateEntity.from(certificate), false, true, state);
        writer.recordPlatformUuid(row.getUuid(), PLATFORM_UUID);
        return row;
    }

    private TrustedCertificate persistPlatformRowPendingRemoval(Certificate certificate) {
        TrustedCertificate row = persistPlatformRow(certificate, TrustedCertificatePlatformState.APPLIED);
        writer.markRemovalPending(row.getUuid());
        writer.recordObserved(row.getUuid(), TrustedCertificatePlatformState.REMOVING, null, OffsetDateTime.now());
        return row;
    }

    private TrustedCertificate persistBothPurposesRow(Certificate certificate) {
        TrustedCertificate row = writer
                .insert(X509CertificateEntity.from(certificate), true, true, TrustedCertificatePlatformState.APPLIED);
        writer.recordPlatformUuid(row.getUuid(), PLATFORM_UUID);
        return row;
    }

    private static TrustedCertificateUpdateRequestDto anUpdateRequest(TrustedCertificate row,
            Set<TrustedCertificatePurpose> purposes) {
        TrustedCertificateUpdateRequestDto request = new TrustedCertificateUpdateRequestDto();
        request.setUuids(List.of(row.getUuid().toString()));
        request.setPurposes(purposes);
        return request;
    }

    private static TrustedCertificateRemoveRequestDto aRemoveRequest(TrustedCertificate row) {
        TrustedCertificateRemoveRequestDto request = new TrustedCertificateRemoveRequestDto();
        request.setUuids(List.of(row.getUuid().toString()));
        return request;
    }

    private static void stubDelete(String platformUuid) {
        wireMockServer
                .stubFor(
                        delete(urlPathEqualTo(BASE_PATH + "/" + platformUuid)).willReturn(aResponse().withStatus(204)));
    }

    private static void awaitCreateRequest() {
        Awaitility
                .await("the platform receives the create")
                .atMost(Duration.ofSeconds(20))
                .until(() -> !wireMockServer.findAll(postRequestedFor(urlPathEqualTo(BASE_PATH))).isEmpty());
    }

    private void archive(Certificate certificate) {
        Certificate reloaded = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow();
        reloaded.setArchived(true);
        certificateRepository.saveAndFlush(reloaded);
    }

    private void enableValidationWithExpiringThreshold(int days) {
        CertificateValidationSettingsDto validation = new CertificateValidationSettingsDto();
        validation.setEnabled(true);
        validation.setExpiringThreshold(days);
        CertificateSettingsDto certificates = new CertificateSettingsDto();
        certificates.setValidation(validation);
        PlatformSettingsDto platform = new PlatformSettingsDto();
        platform.setCertificates(certificates);
        settingsCache.cacheSettings(SettingsSection.PLATFORM, platform);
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

    private static void stubApply(int status) {
        wireMockServer.stubFor(post(urlPathEqualTo(APPLY_PATH)).willReturn(aResponse().withStatus(status)));
    }

    private static void stubList(X509Certificate certificate, String platformUuid, String state) throws Exception {
        String content = Base64.getEncoder().encodeToString(certificate.getEncoded());
        wireMockServer
                .stubFor(get(urlPathEqualTo(BASE_PATH))
                        .willReturn(okJson("[{\"uuid\":\"%s\",\"certificateContent\":\"%s\",\"state\":\"%s\"}]"
                                .formatted(platformUuid, content, state))));
    }

    /** The certificates the creates sent to the platform, parsed from the PEM each request carried. */
    private static List<X509Certificate> sentCertificates() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        List<X509Certificate> sent = new ArrayList<>();
        for (LoggedRequest request : wireMockServer.findAll(postRequestedFor(urlPathEqualTo(BASE_PATH)))) {
            JsonNode body = mapper.readTree(request.getBodyAsString());
            String pem = new String(Base64.getDecoder().decode(body.get("certificateContent").asText()),
                    StandardCharsets.US_ASCII);
            sent.add(CertificateUtil.parseCertificate(pem));
        }
        return sent;
    }
}

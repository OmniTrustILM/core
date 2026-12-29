package com.otilm.core.certificate.type;

import com.otilm.api.exception.CertificateRequestException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.core.certificate.CertificateFormat;
import com.otilm.api.model.core.certificate.CertificateFormatEncoding;
import com.otilm.api.model.core.certificate.CertificateOperation;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateSubjectType;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.compliance.ComplianceStatus;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.core.attribute.CvcRequestAttributes;
import com.otilm.core.certificate.type.cvc.CvcCodec;
import com.otilm.core.certificate.type.cvc.CvcCrypto;
import com.otilm.core.certificate.type.cvc.CvcRequest;
import com.otilm.core.certificate.type.cvc.CvcSignatureAlgorithm;
import com.otilm.core.certificate.type.cvc.CvcSigningKey;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.CvcCertificateRequestEntity;
import com.otilm.core.service.CryptographicOperationInternalService;
import com.otilm.core.util.CvcMutatedFixtures;
import com.otilm.core.util.PkiFixtures;
import java.security.KeyPair;
import java.security.Security;
import java.security.Signature;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.Month;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.CvcFixtures.read;
import static com.otilm.core.util.builders.RequestAttributeV3Builder.aCustomAttribute;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class CvcCertificateTypeHandlerTest {

    private static final String TERMINAL = "terminal-00001.cvc-der";
    private static final String NOT_CVC_HOLDER = "FRFOREIGN00001";

    private final CvcCertificateTypeHandler handler = new CvcCertificateTypeHandler();

    @Test
    void fixesTheRequestAttributesToTheCvcSet_whenAskedForThem() {
        // given — a type whose requests have a holder reference, not the attributes of an RA profile

        // when
        Optional<List<DataAttributeV3>> attributes = handler.fixedRequestAttributes();

        // then
        assertThat(attributes)
                .hasValueSatisfying(set -> assertThat(set)
                        .extracting(DataAttributeV3::getName)
                        .containsExactly(CvcRequestAttributes.HOLDER_REFERENCE_ATTRIBUTE_NAME));
    }

    @Test
    void declaresValidationRenewalRekeyAndComplianceCheck_whenAskedForTheSupportedOperations() {
        // given — a handler for a type that is validated with its chain, checked for compliance, and renewed and
        // rekeyed with a request of the client, not revoked

        // when
        Set<CertificateOperation> operations = handler.supportedOperations();

        // then
        assertThat(operations)
                .containsExactlyInAnyOrder(CertificateOperation.VALIDATE, CertificateOperation.VALIDATE_CHAIN,
                        CertificateOperation.RENEW, CertificateOperation.REKEY, CertificateOperation.CHECK_COMPLIANCE);
    }

    @Test
    void declaresCvcAsItsTypeCode_whenAsked() {
        // given — a handler for CVC

        // when
        String typeCode = handler.typeCode();

        // then
        assertThat(typeCode).isEqualTo("CVC");
    }

    @Test
    void readsRequestsInTheCvcFormat_whenNoFormatIsNamed() {
        // given — a handler for CVC

        // when
        CertificateRequestFormat format = handler.defaultRequestFormat();

        // then
        assertThat(format).isEqualTo(CertificateRequestFormat.CVC);
    }

    @Test
    void keepsTheContentOfCertificates_whenAskedWhetherTheTypeStoresThem() {
        // given — a handler for CVC

        // when
        boolean stores = handler.storesCertificates();

        // then
        assertThat(stores).isTrue();
    }

    @Test
    void createsCvcEntities_whenAskedForANewCertificate() {
        // given — a handler for CVC

        // when
        Certificate certificate = handler.newCertificate();

        // then
        assertThat(certificate).isInstanceOf(CvcCertificateEntity.class);
    }

    @Test
    void offersNoAsn1View() {
        // given
        byte[] certificate = read(TERMINAL);

        // when
        ThrowingCallable read = () -> handler.asn1Structure(certificate);

        // then
        assertThatThrownBy(read)
                .isInstanceOf(UnsupportedCertificateTypeException.class)
                .hasMessageContaining("of type " + CertificateType.CVC.getCode());
    }

    @Test
    void leavesRenewalOutOfTheAutomaticOnes_whenAskedForTheAutomaticRenewalOperations() {
        // given — a CVC is renewed from a request of its holder, which the platform cannot build

        // when
        Set<CertificateOperation> operations = handler.automaticRenewalOperations();

        // then
        assertThat(operations).doesNotContain(CertificateOperation.RENEW).contains(CertificateOperation.REKEY);
    }

    // ── ParsingCertificates ──────────────────────────────────────────────────
    @Nested
    class ParsingCertificates {

        @Test
        void describesTheCertificate_whenTheContentIsACvc() {
            // given
            byte[] content = read(TERMINAL);

            // when
            ParsedCertificate parsed = handler.parseCertificate(content).orElseThrow();

            // then
            CertificateProperties properties = parsed.properties();
            assertThat(parsed.typeCode()).isEqualTo("CVC");
            assertThat(parsed.encoded()).isEqualTo(content);
            assertThat(properties.identifier()).isEqualTo("SEILMTERM00001");
            assertThat(properties.holder()).isEqualTo("SEILMTERM00001");
            assertThat(properties.issuerReference()).isEqualTo("SEILMDV00001");
            assertThat(properties.publicKey()).isNotNull();
            assertThat(properties.fingerprint()).hasSize(64);
            assertThat(properties.validity().precision()).isEqualTo(ValidityPrecision.DATE);
            assertThat(properties.validity().notBefore()).isEqualTo(Instant.parse("2026-10-30T00:00:00Z"));
            assertThat(properties.validity().notAfter()).isEqualTo(Instant.parse("2027-01-28T00:00:00Z"));
        }

        @Test
        void describesTheCertificateAsValid_whenTheExpirationDateIsToday() {
            // given
            ParsedCertificate parsed = parseCertificate(TERMINAL);
            Instant laterOnTheExpirationDate = Instant.parse("2027-01-28T23:59:59Z");

            // when
            ValidityStatus status = parsed.properties().statusAt(laterOnTheExpirationDate);

            // then
            assertThat(status).isEqualTo(ValidityStatus.VALID);
        }

        @Test
        void describesTheCertificateAsExpired_whenTheDayAfterTheExpirationDateStarts() {
            // given
            ParsedCertificate parsed = parseCertificate(TERMINAL);
            Instant theNextDay = Instant.parse("2027-01-29T00:00:00Z");

            // when
            ValidityStatus status = parsed.properties().statusAt(theNextDay);

            // then
            assertThat(status).isEqualTo(ValidityStatus.EXPIRED);
        }

        @Test
        void returnsEmpty_whenTheContentIsARequest() {
            // given
            byte[] request = read("request-00001.cvreq");

            // when
            Optional<ParsedCertificate> parsed = handler.parseCertificate(request);

            // then
            assertThat(parsed).isEmpty();
        }

        @Test
        void returnsEmpty_whenTheContentIsNotCvc() {
            // given
            byte[] notCvc = {0x30, 0x03, 0x02, 0x01, 0x01};

            // when
            Optional<ParsedCertificate> parsed = handler.parseCertificate(notCvc);

            // then
            assertThat(parsed).isEmpty();
        }

        @Test
        void refusesTheContent_whenItStartsLikeACvcButIsTruncated() {
            // given
            byte[] content = read(TERMINAL);
            byte[] truncated = Arrays.copyOf(content, content.length - 20);

            // when
            ThrowingCallable parsing = () -> handler.parseCertificate(truncated);

            // then
            assertThatThrownBy(parsing).isInstanceOf(CertificateTypeHandlerException.class);
        }

        @Test
        void refusesTheCertificate_whenADvCarriesDomainParameters() {
            // given
            byte[] dvWithParameters = CvcMutatedFixtures
                    .certificateWithKey("dv.cvc-der", CvcMutatedFixtures.keyOf("cvca.cvc-der"));

            // when
            ThrowingCallable parsing = () -> handler.parseCertificate(dvWithParameters);

            // then
            assertThatThrownBy(parsing)
                    .isInstanceOf(CertificateTypeHandlerException.class)
                    .hasMessageContaining("domain parameters");
        }

        @Test
        void refusesTheCertificate_whenASelfSignedCvcaCarriesNoDomainParameters() {
            // given
            byte[] cvcaWithoutParameters = CvcMutatedFixtures.selfSignedCvcaWithoutParameters();

            // when
            ThrowingCallable parsing = () -> handler.parseCertificate(cvcaWithoutParameters);

            // then
            assertThatThrownBy(parsing)
                    .isInstanceOf(CertificateTypeHandlerException.class)
                    .hasMessageContaining("domain parameters");
        }

        @Test
        void acceptsTheLinkCertificate_whenItCarriesNoDomainParameters() {
            // given
            byte[] linkWithoutParameters = CvcMutatedFixtures
                    .certificateWithKey("rollover-link.cvc-der", CvcMutatedFixtures.keyOf("dv.cvc-der"));

            // when
            Optional<ParsedCertificate> parsed = handler.parseCertificate(linkWithoutParameters);

            // then
            assertThat(parsed).isPresent();
        }

        @Test
        void acceptsTheCertificate_whenItNamesItselfButItsSignatureIsOfAnotherKey() {
            // given — a link certificate that kept the reference, which is not self-signed and so may omit the
            // parameters
            byte[] linkWithoutParameters = CvcMutatedFixtures
                    .certificateWithKey("link-same-reference.cvc-der", CvcMutatedFixtures.keyOf("dv.cvc-der"));

            // when
            Optional<ParsedCertificate> parsed = handler.parseCertificate(linkWithoutParameters);

            // then
            assertThat(parsed).isPresent();
        }
    }

    // ── ParsingRequests ──────────────────────────────────────────────────────
    @Nested
    class ParsingRequests {

        @Test
        void describesTheRequest_whenTheContentIsAPlainRequest() {
            // given
            byte[] content = read("request-00001.cvreq");

            // when
            ParsedRequest parsed = handler.parseRequest(content).orElseThrow();

            // then
            assertThat(parsed.typeCode()).isEqualTo("CVC");
            assertThat(parsed.format()).isEqualTo(CertificateRequestFormat.CVC);
            assertThat(parsed.holder()).isEqualTo("SEILMTERM00001");
            assertThat(parsed.publicKey()).isNotNull();
            assertThat(parsed.encoded()).isEqualTo(content);
        }

        @Test
        void describesTheRequest_whenTheContentIsAnAuthenticatedRequest() {
            // given
            byte[] content = read("request-authenticated-00004.cvreq");

            // when
            ParsedRequest parsed = handler.parseRequest(content).orElseThrow();

            // then
            assertThat(parsed.holder()).isEqualTo("SEILMTERM00004");
        }

        @Test
        void returnsEmpty_whenTheContentIsACertificate() {
            // given
            byte[] certificate = read(TERMINAL);

            // when
            Optional<ParsedRequest> parsed = handler.parseRequest(certificate);

            // then
            assertThat(parsed).isEmpty();
        }

        @Test
        void returnsEmpty_whenTheContentIsNotCvc() {
            // given
            byte[] notCvc = {0x30, 0x03, 0x02, 0x01, 0x01};

            // when
            Optional<ParsedRequest> parsed = handler.parseRequest(notCvc);

            // then
            assertThat(parsed).isEmpty();
        }

        @Test
        void readsTheRequest_whenItIsBase64AndInTheCvcFormat() throws Exception {
            // given
            String content = Base64.getEncoder().encodeToString(read("request-00001.cvreq"));

            // when
            ParsedRequest parsed = handler.readRequest(content, CertificateRequestFormat.CVC);

            // then
            assertThat(parsed.holder()).isEqualTo("SEILMTERM00001");
        }

        @Test
        void refusesTheRequest_whenTheFormatIsNotCvc() {
            // given
            String content = Base64.getEncoder().encodeToString(read("request-00001.cvreq"));

            // when
            ThrowingCallable reading = () -> handler.readRequest(content, CertificateRequestFormat.PKCS10);

            // then
            assertThatThrownBy(reading).isInstanceOf(CertificateRequestException.class);
        }

        @Test
        void refusesTheRequest_whenItIsNotBase64() {
            // given
            String content = "not base64!";

            // when
            ThrowingCallable reading = () -> handler.readRequest(content, CertificateRequestFormat.CVC);

            // then
            assertThatThrownBy(reading).isInstanceOf(CertificateRequestException.class);
        }

        @Test
        void refusesTheRequest_whenItCarriesNoDomainParameters() {
            // given
            byte[] withoutParameters = CvcMutatedFixtures
                    .requestWithKey("request-00001.cvreq", CvcMutatedFixtures.keyOf("dv.cvc-der"));

            // when
            ThrowingCallable parsing = () -> handler.parseRequest(withoutParameters);

            // then
            assertThatThrownBy(parsing)
                    .isInstanceOf(CertificateTypeHandlerException.class)
                    .hasMessageContaining("domain parameters");
        }

        @Test
        void refusesToGenerateARekeyRequest_whenTheClientDoesNotSendOne() {
            // given
            ParsedCertificate current = parseCertificate(TERMINAL);

            // when
            ThrowingCallable generating = () -> handler.generateRekeyRequest(current, null);

            // then
            assertThatThrownBy(generating).isInstanceOf(CertificateTypeHandlerException.class);
        }
    }

    // ── VerifyingSignatures ──────────────────────────────────────────────────
    @Nested
    class VerifyingSignatures {

        @Test
        void acceptsTheCvca_whenItIsCheckedWithItsOwnKey() {
            // given
            ParsedCertificate cvca = parseCertificate("cvca.cvc-der");

            // when
            boolean valid = handler.verifySignature(cvca, null);

            // then
            assertThat(valid).isTrue();
        }

        @Test
        void acceptsTheDv_whenItIsCheckedWithTheCvca() {
            // given
            ParsedCertificate cvca = parseCertificate("cvca.cvc-der");
            ParsedCertificate dv = parseCertificate("dv.cvc-der");

            // when
            boolean valid = handler.verifySignature(dv, cvca);

            // then
            assertThat(valid).isTrue();
        }

        @Test
        void acceptsTheTerminal_whenItIsCheckedWithTheDv() {
            // given
            ParsedCertificate dv = parseCertificate("dv.cvc-der");
            ParsedCertificate terminal = parseCertificate(TERMINAL);

            // when
            boolean valid = handler.verifySignature(terminal, dv);

            // then
            assertThat(valid).isTrue();
        }

        @Test
        void refusesTheCertificate_whenItIsCheckedWithAnotherIssuer() {
            // given
            ParsedCertificate cvca = parseCertificate("cvca.cvc-der");
            ParsedCertificate terminal = parseCertificate(TERMINAL);

            // when
            boolean valid = handler.verifySignature(terminal, cvca);

            // then
            assertThat(valid).isFalse();
        }

        @Test
        void acceptsAPlainRequest_whenItIsSelfSignedAndReplacesNothing() {
            // given
            ParsedRequest request = parseRequest("request-00001.cvreq");

            // when
            boolean valid = handler.verifySignature(request, null);

            // then
            assertThat(valid).isTrue();
        }

        @Test
        void refusesAPlainRequest_whenItReplacesACertificate() {
            // given
            ParsedRequest request = parseRequest("request-00001.cvreq");
            ParsedCertificate current = parseCertificate(TERMINAL);

            // when
            boolean valid = handler.verifySignature(request, current);

            // then
            assertThat(valid).isFalse();
        }

        @Test
        void acceptsAnAuthenticatedRequest_whenTheCurrentCertificateHoldsTheOuterKey() {
            // given
            ParsedRequest request = parseRequest("request-authenticated-00004.cvreq");
            ParsedCertificate current = parseCertificate("terminal-00002.cvc-der");

            // when
            boolean valid = handler.verifySignature(request, current);

            // then
            assertThat(valid).isTrue();
        }

        @Test
        void refusesAnAuthenticatedRequest_whenTheCurrentCertificateIsAnotherOne() {
            // given
            ParsedRequest request = parseRequest("request-authenticated-00004.cvreq");
            ParsedCertificate another = parseCertificate(TERMINAL);

            // when
            boolean valid = handler.verifySignature(request, another);

            // then
            assertThat(valid).isFalse();
        }

        @Test
        void refusesAnAuthenticatedRequest_whenTheOuterReferenceIsNotTheHolderOfTheCurrentCertificate() {
            // given — the current certificate holds the key that made the outer signature, under another holder
            ParsedRequest request = parseRequest("request-authenticated-00004.cvreq");
            byte[] sameKeyOtherHolder = CvcMutatedFixtures
                    .certificateWithKey(TERMINAL, CvcMutatedFixtures.keyOf("terminal-00002.cvc-der"));
            ParsedCertificate current = handler.parseCertificate(sameKeyOtherHolder).orElseThrow();

            // when
            boolean valid = handler.verifySignature(request, current);

            // then
            assertThat(valid).isFalse();
        }

        @Test
        void refusesAnAuthenticatedRequest_whenItsOuterSignatureWasChanged() {
            // given — the signature is the last object of the authenticated request
            byte[] content = read("request-authenticated-00004.cvreq");
            content[content.length - 1] ^= 0x01;
            ParsedRequest tampered = handler.parseRequest(content).orElseThrow();
            ParsedCertificate current = parseCertificate("terminal-00002.cvc-der");

            // when
            boolean valid = handler.verifySignature(tampered, current);

            // then
            assertThat(valid).isFalse();
        }

        @Test
        void refusesAnAuthenticatedRequest_whenThereIsNoCurrentCertificate() {
            // given
            ParsedRequest request = parseRequest("request-authenticated-00004.cvreq");

            // when
            boolean valid = handler.verifySignature(request, null);

            // then
            assertThat(valid).isFalse();
        }

        @Test
        void refusesARequest_whenItsSignatureWasChanged() {
            // given
            byte[] content = read("request-00001.cvreq");
            content[content.length - 1] ^= 0x01;
            ParsedRequest tampered = handler.parseRequest(content).orElseThrow();

            // when
            boolean valid = handler.verifySignature(tampered, null);

            // then
            assertThat(valid).isFalse();
        }

        @Test
        void tellsTheDvAsTheIssuer_whenTheAuthorityReferenceAndTheSignatureMatch() {
            // given
            ParsedCertificate dv = parseCertificate("dv.cvc-der");
            ParsedCertificate terminal = parseCertificate(TERMINAL);

            // when
            boolean issuedByDv = handler.isIssuedBy(terminal, dv);

            // then
            assertThat(issuedByDv).isTrue();
        }

        @Test
        void doesNotTellTheCvcaAsTheIssuer_whenItIsNotTheAuthorityTheCertificateNames() {
            // given
            ParsedCertificate cvca = parseCertificate("cvca.cvc-der");
            ParsedCertificate terminal = parseCertificate(TERMINAL);

            // when
            boolean issuedByCvca = handler.isIssuedBy(terminal, cvca);

            // then
            assertThat(issuedByCvca).isFalse();
        }

        @Test
        void tellsTheOldCvcaAsTheIssuerOfTheLink_whenTheLinkIsSignedWithItsKey() {
            // given
            ParsedCertificate oldCvca = parseCertificate("rollover-old-cvca.cvc-der");
            ParsedCertificate link = parseCertificate("rollover-link.cvc-der");

            // when
            boolean issuedByOldCvca = handler.isIssuedBy(link, oldCvca);

            // then
            assertThat(issuedByOldCvca).isTrue();
        }

        @Test
        void tellsTheCertificateThatSignedAsTheIssuer_whenAnotherOneHasTheSameHolderReference() {
            // given — another CVCA certificate has the holder reference of the old one with a new key
            ParsedCertificate oldCvca = parseCertificate("rollover-old-cvca.cvc-der");
            ParsedCertificate link = parseCertificate("rollover-link.cvc-der");

            // when
            boolean byTheKeyThatSigned = handler.isIssuedBy(link, oldCvca);

            // then
            assertThat(byTheKeyThatSigned).isTrue();
        }

        @Test
        void doesNotTellTheCertificateOfAnotherKeyAsTheIssuer_whenItHasTheSameHolderReference() {
            // given
            ParsedCertificate sameReferenceNewKey = parseCertificate("link-same-reference.cvc-der");
            ParsedCertificate link = parseCertificate("rollover-link.cvc-der");

            // when
            boolean byTheOtherKey = handler.isIssuedBy(link, sameReferenceNewKey);

            // then
            assertThat(byTheOtherKey).isFalse();
        }
    }

    // ── CheckingRequests ─────────────────────────────────────────────────────
    @Nested
    class CheckingRequests {

        @Test
        void acceptsTheSameKey_whenARequestAsksForTheSameKeyAgain() {
            // given
            ParsedRequest request = parseRequest("request-00001.cvreq");
            ParsedCertificate current = parseCertificate(TERMINAL);

            // when
            ThrowingCallable checking = () -> handler.requireSameKey(request, current);
            Throwable thrown = catchThrowable(checking);

            // then
            assertThat(thrown).isNull();
        }

        @Test
        void refusesAnotherKey_whenARequestShouldKeepTheKey() {
            // given
            ParsedRequest request = parseRequest("request-p384-00005.cvreq");
            ParsedCertificate current = parseCertificate(TERMINAL);

            // when
            ThrowingCallable checking = () -> handler.requireSameKey(request, current);

            // then
            assertThatThrownBy(checking).isInstanceOf(ValidationException.class);
        }

        @Test
        void refusesTheRequest_whenItKeepsTheKeyForAnotherHolder() {
            // given
            ParsedRequest request = handler
                    .parseRequest(CvcMutatedFixtures.requestWithHolder("request-00001.cvreq", NOT_CVC_HOLDER))
                    .orElseThrow();
            ParsedCertificate current = parseCertificate(TERMINAL);

            // when
            ThrowingCallable checking = () -> handler.requireSameKey(request, current);

            // then
            assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining(NOT_CVC_HOLDER);
        }

        @ParameterizedTest
        @ValueSource(strings = {"FRILMTERM00001", "SEILMXERM00001"})
        void refusesTheRequest_whenItKeepsTheKeyForAHolderOfAnotherCountryOrMnemonic(String otherHolder) {
            // given
            ParsedRequest request = handler
                    .parseRequest(CvcMutatedFixtures.requestWithHolder("request-00001.cvreq", otherHolder))
                    .orElseThrow();
            ParsedCertificate current = parseCertificate(TERMINAL);

            // when
            ThrowingCallable checking = () -> handler.requireSameKey(request, current);

            // then
            assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining(otherHolder);
        }

        @ParameterizedTest
        @ValueSource(strings = {"FRILMTERM00005", "SEILMXERM00005"})
        void refusesTheRequest_whenItCarriesANewKeyForAHolderOfAnotherCountryOrMnemonic(String otherHolder) {
            // given
            ParsedRequest request = handler
                    .parseRequest(CvcMutatedFixtures.requestWithHolder("request-p384-00005.cvreq", otherHolder))
                    .orElseThrow();
            ParsedCertificate current = parseCertificate(TERMINAL);

            // when
            ThrowingCallable checking = () -> handler.checkRekeyRequest(request, current);

            // then
            assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining(otherHolder);
        }

        @Test
        void doesNotReuseTheStoredRequest_whenACertificateIsRenewed() {
            // given — the CVC handler, with nothing else to set up

            // when
            boolean reuses = handler.reusesStoredRequest();

            // then
            assertThat(reuses).isFalse();
        }

        @Test
        void takesACvcaForItsOwnIssuer_whenItIsSignedWithItsOwnKey() {
            // given
            ParsedCertificate cvca = parseCertificate("cvca.cvc-der");

            // when
            boolean issuedByItself = handler.isIssuedBy(cvca, cvca);

            // then
            assertThat(issuedByItself).isTrue();
        }

        @Test
        void doesNotTakeADocumentVerifierForItsOwnIssuer_whenItIsSignedWithItsOwnKey() {
            // given
            ParsedCertificate dv = handler
                    .parseCertificate(CvcMutatedFixtures.selfSignedDocumentVerifier())
                    .orElseThrow();

            // when
            boolean issuedByItself = handler.isIssuedBy(dv, dv);

            // then
            assertThat(issuedByItself).isFalse();
        }

        @Test
        void asksForTheChainOfTheAuthority_whenRequestsAreCheckedAgainstIt() {
            // given — the CVC handler, with nothing else to set up

            // when
            boolean needsChain = handler.needsIssuerChain();

            // then
            assertThat(needsChain).isTrue();
        }

        @Test
        void acceptsASuccessiveRequest_whenItIsAuthenticatedByTheCurrentCertificate() {
            // given
            handler.setClock(Clock.fixed(Instant.parse("2026-12-15T10:00:00Z"), ZoneOffset.UTC));
            ParsedRequest request = parseRequest("request-authenticated-00004.cvreq");
            ParsedCertificate current = parseCertificate("terminal-00002.cvc-der");

            // when
            ThrowingCallable checking = () -> handler.checkSuccessiveRequest(request, current);
            Throwable thrown = catchThrowable(checking);

            // then
            assertThat(thrown).isNull();
        }

        @Test
        void refusesASuccessiveRequest_whenTheCurrentCertificateIsExpired() {
            // given
            Instant afterExpiration = Instant.parse("2027-01-29T00:00:00Z");
            handler.setClock(Clock.fixed(afterExpiration, ZoneOffset.UTC));
            ParsedRequest request = parseRequest("request-authenticated-00004.cvreq");
            ParsedCertificate current = parseCertificate("terminal-00002.cvc-der");

            // when
            ThrowingCallable checking = () -> handler.checkSuccessiveRequest(request, current);

            // then
            assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("is expired");
        }

        @Test
        void acceptsASuccessiveRequest_whenTheCurrentCertificateExpiresToday() {
            // given — the whole expiration day counts as valid
            Instant lateOnExpirationDate = Instant.parse("2027-01-28T23:59:59Z");
            handler.setClock(Clock.fixed(lateOnExpirationDate, ZoneOffset.UTC));
            ParsedRequest request = parseRequest("request-authenticated-00004.cvreq");
            ParsedCertificate current = parseCertificate("terminal-00002.cvc-der");

            // when
            ThrowingCallable checking = () -> handler.checkSuccessiveRequest(request, current);
            Throwable thrown = catchThrowable(checking);

            // then
            assertThat(thrown).isNull();
        }

        @Test
        void refusesASuccessiveRequest_whenTheCurrentCertificateIsNotValidYet() {
            // given
            Instant beforeEffectiveDate = Instant.parse("2026-10-29T00:00:00Z");
            handler.setClock(Clock.fixed(beforeEffectiveDate, ZoneOffset.UTC));
            ParsedRequest request = parseRequest("request-authenticated-00004.cvreq");
            ParsedCertificate current = parseCertificate("terminal-00002.cvc-der");

            // when
            ThrowingCallable checking = () -> handler.checkSuccessiveRequest(request, current);

            // then
            assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("not valid yet");
        }

        @Test
        void refusesASuccessiveRequest_whenItCarriesNoOuterSignature() {
            // given
            handler.setClock(Clock.fixed(Instant.parse("2026-12-15T10:00:00Z"), ZoneOffset.UTC));
            ParsedRequest request = parseRequest("request-00001.cvreq");
            ParsedCertificate current = parseCertificate("terminal-00001.cvc-der");

            // when
            ThrowingCallable checking = () -> handler.checkSuccessiveRequest(request, current);

            // then
            assertThatThrownBy(checking)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("outer signature");
        }

        @Test
        void refusesASuccessiveRequest_whenTheOuterSignatureDoesNotMatchTheCurrentCertificate() {
            // given
            handler.setClock(Clock.fixed(Instant.parse("2026-12-15T10:00:00Z"), ZoneOffset.UTC));
            ParsedRequest request = parseRequest("request-authenticated-00004.cvreq");
            ParsedCertificate another = parseCertificate("terminal-00001.cvc-der");

            // when
            ThrowingCallable checking = () -> handler.checkSuccessiveRequest(request, another);

            // then
            assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("do not match");
        }

        @Test
        void acceptsTheRequest_whenItCarriesANewKeyForTheSameHolder() {
            // given
            ParsedRequest request = parseRequest("request-authenticated-00004.cvreq");
            ParsedCertificate current = parseCertificate("terminal-00002.cvc-der");

            // when
            ThrowingCallable checking = () -> handler.checkRekeyRequest(request, current);
            Throwable thrown = catchThrowable(checking);

            // then
            assertThat(thrown).isNull();
        }

        @Test
        void refusesTheRequest_whenItKeepsTheKeyOfTheCurrentCertificate() {
            // given
            ParsedRequest request = parseRequest("request-00001.cvreq");
            ParsedCertificate current = parseCertificate(TERMINAL);

            // when
            ThrowingCallable checking = () -> handler.checkRekeyRequest(request, current);

            // then
            assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("same");
        }

        @Test
        void refusesTheRequest_whenItCarriesANewKeyForAnotherHolder() {
            // given
            ParsedRequest request = handler
                    .parseRequest(CvcMutatedFixtures.requestWithHolder("request-p384-00005.cvreq", NOT_CVC_HOLDER))
                    .orElseThrow();
            ParsedCertificate current = parseCertificate(TERMINAL);

            // when
            ThrowingCallable checking = () -> handler.checkRekeyRequest(request, current);

            // then
            assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining(NOT_CVC_HOLDER);
        }

        @Test
        void acceptsTheRequest_whenItsCurveIsTheCurveOfTheIssuingCvca() {
            // given
            ParsedRequest request = parseRequest("request-00001.cvreq");
            List<ParsedCertificate> chain = List.of(parseCertificate("dv.cvc-der"), parseCertificate("cvca.cvc-der"));

            // when
            ThrowingCallable checking = () -> handler.checkRequestForIssuer(request, chain);
            Throwable thrown = catchThrowable(checking);

            // then
            assertThat(thrown).isNull();
        }

        @Test
        void refusesTheRequest_whenItsCurveIsNotTheCurveOfTheIssuingCvca() {
            // given
            ParsedRequest request = parseRequest("request-p384-00005.cvreq");
            List<ParsedCertificate> chain = List.of(parseCertificate("dv.cvc-der"), parseCertificate("cvca.cvc-der"));

            // when
            ThrowingCallable checking = () -> handler.checkRequestForIssuer(request, chain);

            // then
            assertThatThrownBy(checking)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("domain parameters");
        }

        @Test
        void comparesTheCurveWithTheFirstCvcaOfTheChain_whenAnOlderCvcaFollowsIt() {
            // given — after a rollover the older CVCA follows the one that issues now, and may use other parameters
            ParsedRequest request = parseRequest("request-00001.cvreq");
            byte[] olderCvcaOnAnotherCurve = CvcMutatedFixtures
                    .certificateWithKey("rollover-old-cvca.cvc-der",
                            CvcMutatedFixtures.keyOf("terminal-p384-00005.cvc-der"));
            List<ParsedCertificate> chain = List
                    .of(parseCertificate("dv.cvc-der"), parseCertificate("cvca.cvc-der"),
                            handler.parseCertificate(olderCvcaOnAnotherCurve).orElseThrow());

            // when
            ThrowingCallable checking = () -> handler.checkRequestForIssuer(request, chain);
            Throwable thrown = catchThrowable(checking);

            // then
            assertThat(thrown).isNull();
        }
    }

    // ── StoringRequests ──────────────────────────────────────────────────────
    @Nested
    class StoringRequests {

        @Test
        void fillsTheCertificateFromThePlainRequest_whenACertificateIsRequested() {
            // given
            CvcCertificateEntity entity = new CvcCertificateEntity();
            CertificateState stateBefore = entity.getState();
            ParsedRequest request = parseRequest("request-00001.cvreq");

            // when
            CvcCertificateEntity stamped = (CvcCertificateEntity) handler.stampRequested(entity, request);

            // then
            assertThat(stamped).isSameAs(entity);
            assertThat(stamped.getHolderReference()).isEqualTo("SEILMTERM00001");
            assertThat(stamped.getCommonName()).isEqualTo("SEILMTERM00001");
            assertThat(stamped.getAuthorityReference()).isNull();
            assertThat(stamped.getPublicKeyAlgorithm()).isEqualTo("ECDSA");
            assertThat(stamped.getKeySize()).isEqualTo(256);
            assertThat(stamped.getPublicKeyFingerprint()).isNotBlank();
            assertThat(stamped.getState()).isEqualTo(stateBefore);
        }

        @Test
        void keepsTheInnerReferenceOnly_whenTheRequestIsPlain() {
            // given
            ParsedRequest plain = parseRequest("request-00001.cvreq");

            // when
            CertificateRequestEntity stored = handler.newCertificateRequest(plain);

            // then
            CvcCertificateRequestEntity cvcRequest = (CvcCertificateRequestEntity) stored;
            assertThat(cvcRequest.getHolderReference()).isEqualTo("SEILMTERM00001");
            assertThat(cvcRequest.getCommonName()).isEqualTo("SEILMTERM00001");
            assertThat(cvcRequest.getAuthorityReference()).isEqualTo("SEILMDV00001");
            assertThat(cvcRequest.getAuthenticatedBy()).isNull();
            assertThat(cvcRequest.getPublicKeyAlgorithm()).isEqualTo("ECDSA");
            assertThat(cvcRequest.getCertificateRequestFormat()).isEqualTo(CertificateRequestFormat.CVC);
        }

        @Test
        void keepsTheSignatureAlgorithmOfTheKey_whenARequestIsStored() {
            // given
            ParsedRequest request = parseRequest("request-00001.cvreq");

            // when
            CertificateRequestEntity stored = handler.newCertificateRequest(request);

            // then
            assertThat(stored.getSignatureAlgorithm()).isEqualTo("SHA256withECDSA");
        }

        @Test
        void keepsBothReferences_whenTheRequestIsAuthenticated() {
            // given
            ParsedRequest authenticated = parseRequest("request-authenticated-00004.cvreq");

            // when
            CertificateRequestEntity stored = handler.newCertificateRequest(authenticated);

            // then
            CvcCertificateRequestEntity cvcRequest = (CvcCertificateRequestEntity) stored;
            assertThat(cvcRequest.getHolderReference()).isEqualTo("SEILMTERM00004");
            assertThat(cvcRequest.getAuthorityReference()).isEqualTo("SEILMDV00001");
            assertThat(cvcRequest.getAuthenticatedBy()).isEqualTo("SEILMTERM00002");
        }
    }

    // ── StoringCertificates ──────────────────────────────────────────────────
    @Nested
    class StoringCertificates {

        @Test
        void fillsTheEntityFromTheCertificate_whenATerminalIsIssued() {
            // given
            CvcCertificateEntity entity = new CvcCertificateEntity();
            ParsedCertificate issued = parseCertificate(TERMINAL);

            // when
            CvcCertificateEntity stamped = (CvcCertificateEntity) handler.stampIssued(entity, issued);

            // then
            assertThat(stamped).isSameAs(entity);
            assertThat(stamped.getHolderReference()).isEqualTo("SEILMTERM00001");
            assertThat(stamped.getAuthorityReference()).isEqualTo("SEILMDV00001");
            assertThat(stamped.getRole()).isEqualTo("terminal");
            assertThat(stamped.getTerminalType()).isEqualTo("0.4.0.127.0.7.3.1.2.1");
            assertThat(stamped.getAccessRights()).isEqualTo("03");
            assertThat(stamped.getCommonName()).isEqualTo("SEILMTERM00001");
            assertThat(stamped.getIssuerCommonName()).isEqualTo("SEILMDV00001");
            assertThat(stamped.getSerialNumber()).isNull();
            assertThat(stamped.getPublicKeyAlgorithm()).isEqualTo("ECDSA");
            assertThat(stamped.getKeySize()).isEqualTo(256);
            assertThat(stamped.getPublicKeyFingerprint()).hasSize(64);
            assertThat(stamped.getSubjectType()).isEqualTo(CertificateSubjectType.END_ENTITY);
            assertThat(stamped.getValidationStatus()).isEqualTo(CertificateValidationStatus.NOT_CHECKED);
            assertThat(stamped.getComplianceStatus()).isEqualTo(ComplianceStatus.NOT_CHECKED);
            assertThat(stamped.getEffectiveDate()).isEqualTo(LocalDate.of(2026, Month.OCTOBER, 30));
            assertThat(stamped.getExpirationDate()).isEqualTo(LocalDate.of(2027, Month.JANUARY, 28));
        }

        @Test
        void givesTheRequestAndTheCertificateOfTheSameKeyTheSameFingerprint_whenBothAreStamped() {
            // given
            ParsedRequest request = parseRequest("request-00001.cvreq");
            ParsedCertificate issued = parseCertificate(TERMINAL);

            // when
            CvcCertificateEntity requested = (CvcCertificateEntity) handler
                    .stampRequested(new CvcCertificateEntity(), request);
            CvcCertificateEntity stamped = (CvcCertificateEntity) handler
                    .stampIssued(new CvcCertificateEntity(), issued);

            // then
            assertThat(requested.getPublicKeyFingerprint()).isEqualTo(stamped.getPublicKeyFingerprint());
        }

        @Test
        void marksTheCvcaAsRoot_whenASelfSignedCvcaIsIssued() {
            // given
            ParsedCertificate cvca = parseCertificate("cvca.cvc-der");

            // when
            CvcCertificateEntity stamped = (CvcCertificateEntity) handler.stampIssued(new CvcCertificateEntity(), cvca);

            // then
            assertThat(stamped.getSubjectType()).isEqualTo(CertificateSubjectType.ROOT_CA);
        }

        @Test
        void setsTheSignatureAlgorithmOfItsOwnKey_whenASelfSignedCvcaIsIssued() {
            // given
            ParsedCertificate cvca = parseCertificate("cvca.cvc-der");
            String algorithmOfTheCvcaKey = CvcCrypto
                    .signatureAlgorithmOf(CvcCodec.parseCertificate(cvca.encoded()).body().publicKey());

            // when
            CvcCertificateEntity stamped = (CvcCertificateEntity) handler.stampIssued(new CvcCertificateEntity(), cvca);

            // then
            assertThat(stamped.getSignatureAlgorithm()).isEqualTo(algorithmOfTheCvcaKey);
        }

        @Test
        void setsTheSignatureAlgorithmOfItsOwnKey_whenASelfSignedDocumentVerifierIsIssued() {
            // given
            ParsedCertificate selfSignedDv = handler
                    .parseCertificate(CvcMutatedFixtures.selfSignedDocumentVerifier())
                    .orElseThrow();
            String algorithmOfTheDvKey = CvcCrypto
                    .signatureAlgorithmOf(CvcCodec.parseCertificate(selfSignedDv.encoded()).body().publicKey());

            // when
            CvcCertificateEntity stamped = (CvcCertificateEntity) handler
                    .stampIssued(new CvcCertificateEntity(), selfSignedDv);

            // then
            assertThat(stamped.getSignatureAlgorithm()).isEqualTo(algorithmOfTheDvKey);
        }

        @Test
        void tellsTheSignatureAlgorithmOfTheKeyOfTheIssuer_whenAskedForACertificateItSigned() {
            // given — a DV whose key names SHA-384
            String sha384KeyOid = "0.4.0.127.0.7.2.2.2.2.4";
            String expectedAlgorithm = "SHA384withECDSA";
            byte[] dvWithSha384 = CvcMutatedFixtures
                    .certificateWithKey("dv.cvc-der", CvcMutatedFixtures.keyWithOid("dv.cvc-der", sha384KeyOid));
            ParsedCertificate issuer = handler.parseCertificate(dvWithSha384).orElseThrow();

            // when
            Optional<String> algorithm = handler.signatureAlgorithmOf(issuer);

            // then
            assertThat(algorithm).contains(expectedAlgorithm);
        }

        @Test
        void leavesTheSignatureAlgorithmUnset_whenACvcThatIsNotSelfSignedIsIssued() {
            // given
            ParsedCertificate terminal = parseCertificate(TERMINAL);

            // when
            CvcCertificateEntity stamped = (CvcCertificateEntity) handler
                    .stampIssued(new CvcCertificateEntity(), terminal);

            // then
            assertThat(stamped.getSignatureAlgorithm()).isNull();
        }

        @Test
        void marksTheDvAsIntermediate_whenADvIsIssued() {
            // given
            ParsedCertificate dv = parseCertificate("dv.cvc-der");

            // when
            CvcCertificateEntity stamped = (CvcCertificateEntity) handler.stampIssued(new CvcCertificateEntity(), dv);

            // then
            assertThat(stamped.getSubjectType()).isEqualTo(CertificateSubjectType.INTERMEDIATE_CA);
        }

        @Test
        void marksTheLinkAsIntermediate_whenALinkCertificateIsIssued() {
            // given
            ParsedCertificate link = parseCertificate("rollover-link.cvc-der");

            // when
            CvcCertificateEntity stamped = (CvcCertificateEntity) handler.stampIssued(new CvcCertificateEntity(), link);

            // then
            assertThat(stamped.getSubjectType()).isEqualTo(CertificateSubjectType.INTERMEDIATE_CA);
        }

        @Test
        void marksTheLinkAsIntermediate_whenItNamesItselfButIsSignedByAnotherKey() {
            // given — a link certificate that kept the reference of the CVCA it follows
            ParsedCertificate link = parseCertificate("link-same-reference.cvc-der");

            // when
            CvcCertificateEntity stamped = (CvcCertificateEntity) handler.stampIssued(new CvcCertificateEntity(), link);

            // then
            assertThat(stamped.getSubjectType()).isEqualTo(CertificateSubjectType.INTERMEDIATE_CA);
        }

        @Test
        void storesTheContentInBase64_whenTheCertificateIsStored() {
            // given
            ParsedCertificate certificate = parseCertificate(TERMINAL);

            // when
            String content = handler.contentToStore(certificate);

            // then
            assertThat(Base64.getDecoder().decode(content)).isEqualTo(read(TERMINAL));
        }
    }

    // ── RelatingCertificates ─────────────────────────────────────────────────
    @Nested
    class RelatingCertificates {

        @Test
        void takesThemForTheSameHolderAndIssuer_whenOnlyTheSequenceNumberDiffers() {
            // given
            CvcCertificateEntity first = createIssuedEntity("terminal-00001.cvc-der");
            CvcCertificateEntity successor = createIssuedEntity("terminal-00002.cvc-der");

            // when
            boolean same = handler.sameHolderAndIssuer(successor, first);

            // then
            assertThat(same).isTrue();
        }

        @Test
        void doesNotTakeThemForTheSameHolder_whenTheMnemonicDiffers() {
            // given
            CvcCertificateEntity terminal = createIssuedEntity("terminal-00001.cvc-der");
            CvcCertificateEntity dv = createIssuedEntity("dv.cvc-der");
            dv.setAuthorityReference(terminal.getAuthorityReference());

            // when
            boolean same = handler.sameHolderAndIssuer(terminal, dv);

            // then
            assertThat(same).isFalse();
        }

        @Test
        void takesThemForTheSameIssuer_whenOnlyTheSequenceNumberOfTheAuthorityDiffers() {
            // given — the issuer was rekeyed between the two certificates
            CvcCertificateEntity first = createIssuedEntity("terminal-00001.cvc-der");
            CvcCertificateEntity successor = createIssuedEntity("terminal-00002.cvc-der");
            successor.setAuthorityReference("SEILMDV00002");

            // when
            boolean same = handler.sameHolderAndIssuer(successor, first);

            // then
            assertThat(same).isTrue();
        }

        @Test
        void doesNotTakeThemForTheSameIssuer_whenTheMnemonicOfTheAuthorityDiffers() {
            // given
            CvcCertificateEntity first = createIssuedEntity("terminal-00001.cvc-der");
            CvcCertificateEntity successor = createIssuedEntity("terminal-00002.cvc-der");
            successor.setAuthorityReference("SEILMXX00001");

            // when
            boolean same = handler.sameHolderAndIssuer(successor, first);

            // then
            assertThat(same).isFalse();
        }

        @Test
        void doesNotTakeThemForTheSameHolder_whenACertificateHasNoHolderYet() {
            // given
            CvcCertificateEntity issued = createIssuedEntity("terminal-00001.cvc-der");
            CvcCertificateEntity unfilled = new CvcCertificateEntity();

            // when
            boolean same = handler.sameHolderAndIssuer(unfilled, issued);

            // then
            assertThat(same).isFalse();
        }

        @Test
        void takesTheKeysForTheSame_whenTheCertificatesCarryTheSamePublicKey() {
            // given
            CvcCertificateEntity first = createIssuedEntity("terminal-00001.cvc-der");
            CvcCertificateEntity sameKey = createIssuedEntity("terminal-00001.cvc-der");

            // when
            boolean keptKey = handler.sameKeys(sameKey, first);

            // then
            assertThat(keptKey).isTrue();
        }

        @Test
        void doesNotTakeTheKeysForTheSame_whenThePublicKeysDiffer() {
            // given
            CvcCertificateEntity first = createIssuedEntity("terminal-00001.cvc-der");
            CvcCertificateEntity newKey = createIssuedEntity("terminal-00002.cvc-der");

            // when
            boolean changedKey = handler.sameKeys(newKey, first);

            // then
            assertThat(changedKey).isFalse();
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private CvcCertificateEntity createIssuedEntity(String sample) {
            return (CvcCertificateEntity) handler.stampIssued(new CvcCertificateEntity(), parseCertificate(sample));
        }
    }

    // ── Downloading ──────────────────────────────────────────────────────────
    @Nested
    class Downloading {

        @Test
        void offersTheRawFormatOnly_whenAskedForTheDownloadFormats() {
            // given — CVC has no PKCS#7 form

            // when
            Set<CertificateFormat> formats = handler.downloadFormats();

            // then
            assertThat(formats).isEqualTo(EnumSet.of(CertificateFormat.RAW));
        }

        @Test
        void givesTheDerEncoding_whenOneCertificateIsDownloadedRaw() {
            // given
            ParsedCertificate certificate = parseCertificate(TERMINAL);

            // when
            byte[] encoded = handler.encode(List.of(certificate), CertificateFormat.RAW, CertificateFormatEncoding.DER);

            // then
            assertThat(encoded).isEqualTo(read(TERMINAL));
        }

        @Test
        void refusesPem_whenDownloading() {
            // given
            ParsedCertificate terminal = parseCertificate(TERMINAL);

            // when
            ThrowingCallable asPem = () -> handler
                    .encode(List.of(terminal), CertificateFormat.RAW, CertificateFormatEncoding.PEM);

            // then
            assertThatThrownBy(asPem).isInstanceOf(CertificateTypeHandlerException.class);
        }

        @Test
        void refusesSeveralCertificates_whenDownloading() {
            // given
            ParsedCertificate terminal = parseCertificate(TERMINAL);
            ParsedCertificate dv = parseCertificate("dv.cvc-der");

            // when
            ThrowingCallable several = () -> handler
                    .encode(List.of(terminal, dv), CertificateFormat.RAW, CertificateFormatEncoding.DER);

            // then
            assertThatThrownBy(several).isInstanceOf(CertificateTypeHandlerException.class);
        }
    }

    // ── RefusingMalformedContent ─────────────────────────────────────────────
    @Nested
    class RefusingMalformedContent {

        @Test
        void refusesTheRequest_whenItIsCutOff() {
            // given
            byte[] content = read("request-00001.cvreq");
            byte[] truncated = Arrays.copyOf(content, content.length - 10);

            // when
            ThrowingCallable parsing = () -> handler.parseRequest(truncated);

            // then
            assertThatThrownBy(parsing)
                    .isInstanceOf(CertificateTypeHandlerException.class)
                    .hasMessageContaining("not valid");
        }

        @Test
        void refusesTheRequest_whenItIsCutOffAndSentAsBase64() {
            // given
            byte[] content = read("request-00001.cvreq");
            String truncated = Base64.getEncoder().encodeToString(Arrays.copyOf(content, content.length - 10));

            // when
            ThrowingCallable reading = () -> handler.readRequest(truncated, CertificateRequestFormat.CVC);

            // then
            assertThatThrownBy(reading).isInstanceOf(CertificateRequestException.class);
        }

        @Test
        void refusesTheRequest_whenItsPublicPointIsOnNoCurve() {
            // given
            byte[] content = CvcMutatedFixtures
                    .requestWithKey("request-00001.cvreq", CvcMutatedFixtures.keyWithPointOffTheCurve("cvca.cvc-der"));

            // when
            ThrowingCallable parsing = () -> handler.parseRequest(content);

            // then
            assertThatThrownBy(parsing)
                    .isInstanceOf(CertificateTypeHandlerException.class)
                    .hasMessageContaining("public key");
        }

        @Test
        void doesNotVerifyTheCertificate_whenItsEncodingIsNotACertificate() {
            // given
            ParsedCertificate garbage = copyWithEncoding(parseCertificate(TERMINAL), new byte[]{1, 2, 3});

            // when
            boolean valid = handler.verifySignature(garbage, null);

            // then
            assertThat(valid).isFalse();
        }

        @Test
        void doesNotVerifyTheRequest_whenItsEncodingIsNotARequest() {
            // given
            ParsedRequest garbage = new ParsedRequest("CVC", CertificateRequestFormat.CVC, new byte[]{1, 2, 3},
                    "holder", null);

            // when
            boolean valid = handler.verifySignature(garbage, null);

            // then
            assertThat(valid).isFalse();
        }

        @Test
        void doesNotTellTheIssuer_whenTheEncodingIsNotACertificate() {
            // given
            ParsedCertificate garbage = copyWithEncoding(parseCertificate(TERMINAL), new byte[]{1, 2, 3});
            ParsedCertificate dv = parseCertificate("dv.cvc-der");

            // when
            boolean issuedByDv = handler.isIssuedBy(garbage, dv);

            // then
            assertThat(issuedByDv).isFalse();
        }

        @Test
        void checksNothing_whenTheIssuerChainIsEmpty() {
            // given
            ParsedRequest request = parseRequest("request-00001.cvreq");

            // when
            ThrowingCallable checking = () -> handler.checkRequestForIssuer(request, List.of());
            Throwable thrown = catchThrowable(checking);

            // then
            assertThat(thrown).isNull();
        }
    }

    // ── KeepingTheEncoding ───────────────────────────────────────────────────
    @Nested
    class KeepingTheEncoding {

        @Test
        void keepsTheEncodingOfTheCertificate_whenTheInputArrayIsChangedAfterParsing() {
            // given
            byte[] content = read(TERMINAL);
            ParsedCertificate parsed = handler.parseCertificate(content).orElseThrow();

            // when
            content[content.length - 1] ^= 0x01;

            // then
            assertThat(parsed.encoded()).isEqualTo(read(TERMINAL));
        }

        @Test
        void keepsTheEncodingOfTheRequest_whenTheInputArrayIsChangedAfterParsing() {
            // given
            byte[] content = read("request-00001.cvreq");
            ParsedRequest parsed = handler.parseRequest(content).orElseThrow();

            // when
            content[content.length - 1] ^= 0x01;

            // then
            assertThat(parsed.encoded()).isEqualTo(read("request-00001.cvreq"));
        }

        @Test
        void givesFreshBytes_whenTheCertificateIsEncodedForDownload() {
            // given
            ParsedCertificate certificate = parseCertificate(TERMINAL);
            byte[] first = handler.encode(List.of(certificate), CertificateFormat.RAW, CertificateFormatEncoding.DER);

            // when
            first[0] ^= 0x01;
            byte[] second = handler.encode(List.of(certificate), CertificateFormat.RAW, CertificateFormatEncoding.DER);

            // then
            assertThat(second).isEqualTo(read(TERMINAL));
        }
    }

    // ── GeneratingARequest ───────────────────────────────────────────────────

    @Nested
    @ExtendWith(MockitoExtension.class)
    class GeneratingARequest {

        private static final String HOLDER = "SEILMTERM00009";

        @Mock
        private CryptographicOperationInternalService crypto;

        private final CvcCertificateTypeHandler generating = new CvcCertificateTypeHandler();
        private final RequestSigning signing = new RequestSigning(UUID.randomUUID(), UUID.randomUUID(), List.of(), null,
                null, null);

        @BeforeAll
        static void registerBouncyCastle() {
            Security.addProvider(new BouncyCastleProvider());
        }

        @BeforeEach
        void injectTheCryptographicService() {
            generating.setCryptographicOperationService(crypto);
        }

        @Test
        void returnsRequestThatReadRequestAccepts_whenChainAndHolderGiven() throws Exception {
            // given
            KeyPair keyPair = PkiFixtures.keyPair();
            givenTheTokenSignsWith(keyPair);

            // when
            String request = generating
                    .generateRequest(List.of(), buildHolderReferenceAttributes(HOLDER), CertificateRequestFormat.CVC,
                            signing, readDvChain());

            // then
            CvcRequest parsed = CvcCodec.parseRequest(Base64.getDecoder().decode(request));
            assertThat(parsed.body().holderReference()).isEqualTo(HOLDER);
            assertThat(parsed.body().authorityReference()).isEqualTo("SEILMDV00001");
            assertThat(CvcCrypto.verifyInner(parsed)).isTrue();
            assertThat(generating.readRequest(request, CertificateRequestFormat.CVC).typeCode())
                    .isEqualTo(generating.typeCode());
        }

        @Test
        void refuses_whenTheChainIsEmpty() {
            // given — an authority that gave no CA certificate

            // when
            ThrowingCallable generate = () -> generating
                    .generateRequest(List.of(), buildHolderReferenceAttributes(HOLDER), CertificateRequestFormat.CVC,
                            signing, List.of());

            // then
            assertThatThrownBy(generate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("no CA certificate");
            verifyNoInteractions(crypto);
        }

        @Test
        void refuses_whenTheFirstChainEntryIsNotCvc() {
            // given
            var notCvc = new ParsedCertificate("x509", new byte[]{1, 2, 3}, null);

            // when
            ThrowingCallable generate = () -> generating
                    .generateRequest(List.of(), buildHolderReferenceAttributes(HOLDER), CertificateRequestFormat.CVC,
                            signing, List.of(notCvc));

            // then
            assertThatThrownBy(generate).isInstanceOf(ValidationException.class).hasMessageContaining("not a CVC");
            verifyNoInteractions(crypto);
        }

        @Test
        void refuses_whenTheHolderReferenceIsMissing() {
            // given — no attribute of the request carries the holder reference

            // when
            ThrowingCallable generate = () -> generating
                    .generateRequest(List.of(), List.of(), CertificateRequestFormat.CVC, signing, readDvChain());

            // then
            assertThatThrownBy(generate).isInstanceOf(ValidationException.class).hasMessageContaining("missing");
            verifyNoInteractions(crypto);
        }

        @Test
        void asksNoSignature_whenTheHolderReferenceIsMalformed() {
            // given
            var lowerCaseCountry = "seILM1";

            // when
            ThrowingCallable generate = () -> generating
                    .generateRequest(List.of(), buildHolderReferenceAttributes(lowerCaseCountry),
                            CertificateRequestFormat.CVC, signing, readDvChain());

            // then
            assertThatThrownBy(generate).isInstanceOf(ValidationException.class).hasMessageContaining(lowerCaseCountry);
            verifyNoInteractions(crypto);
        }

        @Test
        void refuses_whenTheFormatIsNotCvc() {
            // given — a request asked for in the format of X.509
            var x509Format = CertificateRequestFormat.PKCS10;

            // when
            ThrowingCallable generate = () -> generating
                    .generateRequest(List.of(), buildHolderReferenceAttributes(HOLDER), x509Format, signing,
                            readDvChain());

            // then
            assertThatThrownBy(generate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(x509Format.getCode());
            verifyNoInteractions(crypto);
        }

        @ParameterizedTest
        @MethodSource("signingsWithAnAlternativeKeyField")
        void refuses_whenTheRequestNamesAnAlternativeKeyField(RequestSigning withAlternativeField) {
            // given — a request that names one field of an alternative key

            // when
            ThrowingCallable generate = () -> generating
                    .generateRequest(List.of(), buildHolderReferenceAttributes(HOLDER), CertificateRequestFormat.CVC,
                            withAlternativeField, readDvChain());

            // then
            assertThatThrownBy(generate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("no alternative key");
            verifyNoInteractions(crypto);
        }

        @Test
        void refuses_whenTheRequestNamesTwoHolderReferences() {
            // given
            List<RequestAttribute> twoHolderReferences = new ArrayList<>(buildHolderReferenceAttributes(HOLDER));
            twoHolderReferences.addAll(buildHolderReferenceAttributes("SEILMTERM00010"));

            // when
            ThrowingCallable generate = () -> generating
                    .generateRequest(List.of(), twoHolderReferences, CertificateRequestFormat.CVC, signing,
                            readDvChain());

            // then
            assertThatThrownBy(generate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("one holder reference");
            verifyNoInteractions(crypto);
        }

        @Test
        void refuses_whenTheTokenSignatureDoesNotVerifyWithTheKeyOfTheRequest() throws Exception {
            // given
            KeyPair keyPair = PkiFixtures.keyPair();
            when(crypto.resolveCvcSigningKey(any(), any(), any()))
                    .thenReturn(new CvcSigningKey(keyPair.getPublic().getEncoded(),
                            new CvcSignatureAlgorithm("SHA-256", CvcSignatureAlgorithm.Scheme.ECDSA)));
            when(crypto.signCvcRequestBody(any(), any(), any(), any())).thenReturn(new byte[64]);

            // when
            ThrowingCallable generate = () -> generating
                    .generateRequest(List.of(), buildHolderReferenceAttributes(HOLDER), CertificateRequestFormat.CVC,
                            signing, readDvChain());

            // then
            assertThatThrownBy(generate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("does not verify");
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static Stream<Arguments> signingsWithAnAlternativeKeyField() {
            UUID key = UUID.randomUUID();
            UUID profile = UUID.randomUUID();
            return Stream
                    .of(arguments(new RequestSigning(key, profile, List.of(), UUID.randomUUID(), null, null)),
                            arguments(new RequestSigning(key, profile, List.of(), null, UUID.randomUUID(), null)),
                            arguments(new RequestSigning(key, profile, List.of(), null, null,
                                    buildHolderReferenceAttributes(HOLDER))));
        }

        private void givenTheTokenSignsWith(KeyPair keyPair) throws Exception {
            when(crypto.resolveCvcSigningKey(any(), any(), any()))
                    .thenReturn(new CvcSigningKey(keyPair.getPublic().getEncoded(),
                            new CvcSignatureAlgorithm("SHA-256", CvcSignatureAlgorithm.Scheme.ECDSA)));
            when(crypto.signCvcRequestBody(any(), any(), any(), any())).thenAnswer(invocation -> {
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

        private List<ParsedCertificate> readDvChain() {
            return List.of(generating.parseCertificate(read("dv.cvc-der")).orElseThrow());
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────────────
    private ParsedCertificate parseCertificate(String name) {
        return handler.parseCertificate(read(name)).orElseThrow();
    }

    private ParsedRequest parseRequest(String name) {
        return handler.parseRequest(read(name)).orElseThrow();
    }

    private static ParsedCertificate copyWithEncoding(ParsedCertificate certificate, byte[] encoded) {
        return new ParsedCertificate(certificate.typeCode(), encoded, certificate.properties());
    }
}

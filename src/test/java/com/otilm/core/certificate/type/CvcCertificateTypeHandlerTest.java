package com.otilm.core.certificate.type;

import com.otilm.api.exception.CertificateRequestException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.core.certificate.CertificateFormat;
import com.otilm.api.model.core.certificate.CertificateFormatEncoding;
import com.otilm.api.model.core.certificate.CertificateOperation;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateSubjectType;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.compliance.ComplianceStatus;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.core.certificate.type.cvc.CvcBuilder;
import com.otilm.core.certificate.type.cvc.CvcFixtures;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.CvcCertificateRequestEntity;
import java.time.Instant;
import java.util.Base64;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import static com.otilm.core.certificate.type.cvc.CvcFixtures.read;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CvcCertificateTypeHandlerTest {

    private final CvcCertificateTypeHandler handler = new CvcCertificateTypeHandler();

    @Test
    void declaresValidationRenewalAndRekey_whenAskedForTheSupportedOperations() {
        // given — a handler for a type that is validated, renewed and rekeyed with a request of the client, not revoked

        // when
        Set<CertificateOperation> operations = handler.supportedOperations();

        // then
        assertThat(operations)
                .containsExactlyInAnyOrder(CertificateOperation.VALIDATE, CertificateOperation.RENEW,
                        CertificateOperation.REKEY);
    }

    @Test
    void readsRequestsInTheCvcFormat_whenNoFormatIsNamed() {
        // given — a handler for CVC

        // when
        CertificateRequestFormat format = handler.defaultRequestFormat();

        // then
        assertThat(handler.typeCode()).isEqualTo("CVC");
        assertThat(format).isEqualTo(CertificateRequestFormat.CVC);
    }

    @Test
    void storesCertificatesAsCvcEntities_whenAskedForANewCertificate() {
        // given — a handler for CVC

        // when
        var certificate = handler.newCertificate();

        // then
        assertThat(handler.storesCertificates()).isTrue();
        assertThat(certificate).isInstanceOf(CvcCertificateEntity.class);
    }

    @Nested
    class ParsingCertificates {

        @Test
        void describesTheCertificate_whenTheContentIsACvc() {
            // given
            byte[] content = read("terminal-00001.cvc-der");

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
        void describesTheLastDayAsValid_whenTheExpirationDateIsToday() {
            // given
            ParsedCertificate parsed = handler.parseCertificate(read("terminal-00001.cvc-der")).orElseThrow();
            Instant laterOnTheExpirationDate = Instant.parse("2027-01-28T23:59:59Z");
            Instant theNextDay = Instant.parse("2027-01-29T00:00:00Z");

            // when
            ValidityStatus onTheLastDay = parsed.properties().statusAt(laterOnTheExpirationDate);
            ValidityStatus afterwards = parsed.properties().statusAt(theNextDay);

            // then
            assertThat(onTheLastDay).isEqualTo(ValidityStatus.VALID);
            assertThat(afterwards).isEqualTo(ValidityStatus.EXPIRED);
        }

        @Test
        void returnsEmpty_whenTheContentIsARequestOrNotCvc() {
            // given
            byte[] request = read("request-00001.cvreq");
            byte[] notCvc = new byte[]{0x30, 0x03, 0x02, 0x01, 0x01};

            // when
            Optional<ParsedCertificate> fromRequest = handler.parseCertificate(request);
            Optional<ParsedCertificate> fromOther = handler.parseCertificate(notCvc);

            // then
            assertThat(fromRequest).isEmpty();
            assertThat(fromOther).isEmpty();
        }

        @Test
        void refusesTheContent_whenItStartsLikeACvcButIsTruncated() {
            // given
            byte[] content = read("terminal-00001.cvc-der");
            byte[] truncated = java.util.Arrays.copyOf(content, content.length - 20);

            // when
            ThrowingCallable parsing = () -> handler.parseCertificate(truncated);

            // then
            assertThatThrownBy(parsing).isInstanceOf(CertificateTypeHandlerException.class);
        }

        @Test
        void refusesTheCertificate_whenADvCarriesDomainParameters() {
            // given
            byte[] dvWithParameters = CvcBuilder.certificateWithKey("dv.cvc-der", CvcBuilder.keyOf("cvca.cvc-der"));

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
            byte[] cvcaWithoutParameters = CvcBuilder
                    .certificateWithKey("cvca.cvc-der", CvcBuilder.keyOf("dv.cvc-der"));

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
            byte[] linkWithoutParameters = CvcBuilder
                    .certificateWithKey("rollover-link.cvc-der", CvcBuilder.keyOf("dv.cvc-der"));

            // when
            Optional<ParsedCertificate> parsed = handler.parseCertificate(linkWithoutParameters);

            // then
            assertThat(parsed).isPresent();
        }
    }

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
        void returnsEmpty_whenTheContentIsACertificateOrNotCvc() {
            // given
            byte[] certificate = read("terminal-00001.cvc-der");
            byte[] notCvc = new byte[]{0x30, 0x03, 0x02, 0x01, 0x01};

            // when
            Optional<ParsedRequest> fromCertificate = handler.parseRequest(certificate);
            Optional<ParsedRequest> fromOther = handler.parseRequest(notCvc);

            // then
            assertThat(fromCertificate).isEmpty();
            assertThat(fromOther).isEmpty();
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
            byte[] withoutParameters = CvcBuilder.requestWithKey("request-00001.cvreq", CvcBuilder.keyOf("dv.cvc-der"));

            // when
            ThrowingCallable parsing = () -> handler.parseRequest(withoutParameters);

            // then
            assertThatThrownBy(parsing)
                    .isInstanceOf(CertificateTypeHandlerException.class)
                    .hasMessageContaining("domain parameters");
        }

        @Test
        void refusesToGenerateARequest_whenTheClientDoesNotSendOne() {
            // given
            ParsedCertificate current = parsedCertificate("terminal-00001.cvc-der");

            // when
            ThrowingCallable generating = () -> handler
                    .generateRequest(List.of(), List.of(), CertificateRequestFormat.CVC, null);
            ThrowingCallable generatingRekey = () -> handler.generateRekeyRequest(current, null);

            // then
            assertThatThrownBy(generating)
                    .isInstanceOf(CertificateTypeHandlerException.class)
                    .hasMessageContaining("client");
            assertThatThrownBy(generatingRekey).isInstanceOf(CertificateTypeHandlerException.class);
        }
    }

    @Nested
    class VerifyingSignatures {

        @Test
        void acceptsEachCertificate_whenItIsCheckedWithItsIssuer() {
            // given
            ParsedCertificate cvca = parsedCertificate("cvca.cvc-der");
            ParsedCertificate dv = parsedCertificate("dv.cvc-der");
            ParsedCertificate terminal = parsedCertificate("terminal-00001.cvc-der");

            // when
            boolean cvcaSelfSigned = handler.verifySignature(cvca, null);
            boolean dvByCvca = handler.verifySignature(dv, cvca);
            boolean terminalByDv = handler.verifySignature(terminal, dv);

            // then
            assertThat(cvcaSelfSigned).isTrue();
            assertThat(dvByCvca).isTrue();
            assertThat(terminalByDv).isTrue();
        }

        @Test
        void refusesTheCertificate_whenItIsCheckedWithAnotherIssuer() {
            // given
            ParsedCertificate cvca = parsedCertificate("cvca.cvc-der");
            ParsedCertificate terminal = parsedCertificate("terminal-00001.cvc-der");

            // when
            boolean terminalByCvca = handler.verifySignature(terminal, cvca);

            // then
            assertThat(terminalByCvca).isFalse();
        }

        @Test
        void acceptsAPlainRequest_whenItIsSelfSigned() {
            // given
            ParsedRequest request = parsedRequest("request-00001.cvreq");

            // when
            boolean valid = handler.verifySignature(request, null);

            // then
            assertThat(valid).isTrue();
        }

        @Test
        void acceptsAnAuthenticatedRequest_whenTheCurrentCertificateHoldsTheOuterKey() {
            // given
            ParsedRequest request = parsedRequest("request-authenticated-00004.cvreq");
            ParsedCertificate current = parsedCertificate("terminal-00002.cvc-der");

            // when
            boolean valid = handler.verifySignature(request, current);

            // then
            assertThat(valid).isTrue();
        }

        @Test
        void refusesAnAuthenticatedRequest_whenTheCurrentCertificateIsAnotherOne() {
            // given
            ParsedRequest request = parsedRequest("request-authenticated-00004.cvreq");
            ParsedCertificate another = parsedCertificate("terminal-00001.cvc-der");

            // when
            boolean valid = handler.verifySignature(request, another);

            // then
            assertThat(valid).isFalse();
        }

        @Test
        void refusesAnAuthenticatedRequest_whenThereIsNoCurrentCertificate() {
            // given
            ParsedRequest request = parsedRequest("request-authenticated-00004.cvreq");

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
        void tellsTheIssuer_whenTheAuthorityReferenceAndTheSignatureMatch() {
            // given
            ParsedCertificate dv = parsedCertificate("dv.cvc-der");
            ParsedCertificate cvca = parsedCertificate("cvca.cvc-der");
            ParsedCertificate terminal = parsedCertificate("terminal-00001.cvc-der");
            ParsedCertificate oldCvca = parsedCertificate("rollover-old-cvca.cvc-der");
            ParsedCertificate link = parsedCertificate("rollover-link.cvc-der");

            // when
            boolean terminalByDv = handler.isIssuedBy(terminal, dv);
            boolean terminalByCvca = handler.isIssuedBy(terminal, cvca);
            boolean linkByOldCvca = handler.isIssuedBy(link, oldCvca);

            // then
            assertThat(terminalByDv).isTrue();
            assertThat(terminalByCvca).isFalse();
            assertThat(linkByOldCvca).isTrue();
        }

        @Test
        void usesTheSignatureToTellTheIssuer_whenTwoCertificatesShareAHolderReference() {
            // given — the link certificate was signed with the old key, and another CVCA certificate has the same
            // holder reference as the old one with a new key
            ParsedCertificate oldCvca = parsedCertificate("rollover-old-cvca.cvc-der");
            ParsedCertificate sameReferenceNewKey = parsedCertificate("link-same-reference.cvc-der");
            ParsedCertificate link = parsedCertificate("rollover-link.cvc-der");

            // when
            boolean byTheKeyThatSigned = handler.isIssuedBy(link, oldCvca);
            boolean byTheOtherKey = handler.isIssuedBy(link, sameReferenceNewKey);

            // then
            assertThat(byTheKeyThatSigned).isTrue();
            assertThat(byTheOtherKey).isFalse();
        }
    }

    @Nested
    class CheckingRequests {

        @Test
        void acceptsTheSameKey_whenARequestAsksForTheSameKeyAgain() {
            // given
            ParsedRequest request = parsedRequest("request-00001.cvreq");
            ParsedCertificate current = parsedCertificate("terminal-00001.cvc-der");

            // when
            ThrowingCallable checking = () -> handler.requireSameKey(request, current);

            // then
            assertThatCode(checking).doesNotThrowAnyException();
        }

        @Test
        void refusesAnotherKey_whenARequestShouldKeepTheKey() {
            // given
            ParsedRequest request = parsedRequest("request-p384-00005.cvreq");
            ParsedCertificate current = parsedCertificate("terminal-00001.cvc-der");

            // when
            ThrowingCallable checking = () -> handler.requireSameKey(request, current);

            // then
            assertThatThrownBy(checking).isInstanceOf(ValidationException.class);
        }

        @Test
        void refusesTheRequest_whenItKeepsTheKeyForAnotherHolder() {
            // given
            String otherHolder = "FRFOREIGN00001";
            ParsedRequest request = handler
                    .parseRequest(CvcBuilder.requestWithHolder("request-00001.cvreq", otherHolder))
                    .orElseThrow();
            ParsedCertificate current = parsedCertificate("terminal-00001.cvc-der");

            // when
            ThrowingCallable checking = () -> handler.requireSameKey(request, current);

            // then
            assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining(otherHolder);
        }

        @Test
        void acceptsTheRequest_whenItCarriesANewKeyForTheSameHolder() {
            // given
            ParsedRequest request = parsedRequest("request-authenticated-00004.cvreq");
            ParsedCertificate current = parsedCertificate("terminal-00002.cvc-der");

            // when
            ThrowingCallable checking = () -> handler.checkRekeyRequest(request, current);

            // then
            assertThatCode(checking).doesNotThrowAnyException();
        }

        @Test
        void refusesTheRequest_whenItKeepsTheKeyOfTheCurrentCertificate() {
            // given
            ParsedRequest request = parsedRequest("request-00001.cvreq");
            ParsedCertificate current = parsedCertificate("terminal-00001.cvc-der");

            // when
            ThrowingCallable checking = () -> handler.checkRekeyRequest(request, current);

            // then
            assertThatThrownBy(checking).isInstanceOf(ValidationException.class).hasMessageContaining("same");
        }

        @Test
        void acceptsTheRequest_whenItsCurveIsTheCurveOfTheIssuingCvca() {
            // given
            ParsedRequest request = parsedRequest("request-00001.cvreq");
            List<ParsedCertificate> chain = List.of(parsedCertificate("dv.cvc-der"), parsedCertificate("cvca.cvc-der"));

            // when
            ThrowingCallable checking = () -> handler.checkRequestForIssuer(request, chain);

            // then
            assertThatCode(checking).doesNotThrowAnyException();
        }

        @Test
        void refusesTheRequest_whenItsCurveIsNotTheCurveOfTheIssuingCvca() {
            // given
            ParsedRequest request = parsedRequest("request-p384-00005.cvreq");
            List<ParsedCertificate> chain = List.of(parsedCertificate("dv.cvc-der"), parsedCertificate("cvca.cvc-der"));

            // when
            ThrowingCallable checking = () -> handler.checkRequestForIssuer(request, chain);

            // then
            assertThatThrownBy(checking)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("domain parameters");
        }
    }

    @Nested
    class StoringRequests {

        @Test
        void fillsTheCertificateFromThePlainRequest_whenACertificateIsRequested() throws Exception {
            // given
            CvcCertificateEntity entity = new CvcCertificateEntity();
            CertificateState stateBefore = entity.getState();
            ParsedRequest request = parsedRequest("request-00001.cvreq");

            // when
            var stamped = (CvcCertificateEntity) handler.stampRequested(entity, request);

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
        void keepsTheInnerReferenceOnly_whenTheRequestIsPlain() throws Exception {
            // given
            ParsedRequest plain = parsedRequest("request-00001.cvreq");

            // when
            var stored = (CvcCertificateRequestEntity) handler.newCertificateRequest(plain);

            // then
            assertThat(stored.getHolderReference()).isEqualTo("SEILMTERM00001");
            assertThat(stored.getCommonName()).isEqualTo("SEILMTERM00001");
            assertThat(stored.getAuthorityReference()).isEqualTo("SEILMDV00001");
            assertThat(stored.getAuthenticatedBy()).isNull();
            assertThat(stored.getPublicKeyAlgorithm()).isEqualTo("ECDSA");
            assertThat(stored.getCertificateRequestFormat()).isEqualTo(CertificateRequestFormat.CVC);
        }

        @Test
        void keepsBothReferences_whenTheRequestIsAuthenticated() throws Exception {
            // given
            ParsedRequest authenticated = parsedRequest("request-authenticated-00004.cvreq");

            // when
            var stored = (CvcCertificateRequestEntity) handler.newCertificateRequest(authenticated);

            // then
            assertThat(stored.getHolderReference()).isEqualTo("SEILMTERM00004");
            assertThat(stored.getAuthorityReference()).isEqualTo("SEILMDV00001");
            assertThat(stored.getAuthenticatedBy()).isEqualTo("SEILMTERM00002");
        }
    }

    @Nested
    class StoringCertificates {

        @Test
        void fillsTheEntityFromTheCertificate_whenATerminalIsIssued() {
            // given
            CvcCertificateEntity entity = new CvcCertificateEntity();
            ParsedCertificate issued = parsedCertificate("terminal-00001.cvc-der");

            // when
            var stamped = (CvcCertificateEntity) handler.stampIssued(entity, issued);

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
            assertThat(stamped.getEffectiveDate()).isEqualTo(java.time.LocalDate.of(2026, 10, 30));
            assertThat(stamped.getExpirationDate()).isEqualTo(java.time.LocalDate.of(2027, 1, 28));
        }

        @Test
        void marksTheSubjectTypeByTheRole_whenACvcaOrADvIsIssued() {
            // given
            ParsedCertificate cvca = parsedCertificate("cvca.cvc-der");
            ParsedCertificate dv = parsedCertificate("dv.cvc-der");
            ParsedCertificate link = parsedCertificate("rollover-link.cvc-der");

            // when
            var cvcaEntity = (CvcCertificateEntity) handler.stampIssued(new CvcCertificateEntity(), cvca);
            var dvEntity = (CvcCertificateEntity) handler.stampIssued(new CvcCertificateEntity(), dv);
            var linkEntity = (CvcCertificateEntity) handler.stampIssued(new CvcCertificateEntity(), link);

            // then
            assertThat(cvcaEntity.getSubjectType()).isEqualTo(CertificateSubjectType.ROOT_CA);
            assertThat(dvEntity.getSubjectType()).isEqualTo(CertificateSubjectType.INTERMEDIATE_CA);
            assertThat(linkEntity.getSubjectType()).isEqualTo(CertificateSubjectType.INTERMEDIATE_CA);
        }

        @Test
        void storesTheContentInBase64_whenTheCertificateIsStored() {
            // given
            ParsedCertificate certificate = parsedCertificate("terminal-00001.cvc-der");

            // when
            String content = handler.contentToStore(certificate);

            // then
            assertThat(Base64.getDecoder().decode(content)).isEqualTo(read("terminal-00001.cvc-der"));
        }
    }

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
            ParsedCertificate certificate = parsedCertificate("terminal-00001.cvc-der");

            // when
            byte[] encoded = handler.encode(List.of(certificate), CertificateFormat.RAW, CertificateFormatEncoding.DER);

            // then
            assertThat(encoded).isEqualTo(read("terminal-00001.cvc-der"));
        }

        @Test
        void refusesPemAndSeveralCertificates_whenDownloading() {
            // given
            ParsedCertificate terminal = parsedCertificate("terminal-00001.cvc-der");
            ParsedCertificate dv = parsedCertificate("dv.cvc-der");

            // when
            ThrowingCallable asPem = () -> handler
                    .encode(List.of(terminal), CertificateFormat.RAW, CertificateFormatEncoding.PEM);
            ThrowingCallable several = () -> handler
                    .encode(List.of(terminal, dv), CertificateFormat.RAW, CertificateFormatEncoding.DER);

            // then
            assertThatThrownBy(asPem).isInstanceOf(CertificateTypeHandlerException.class);
            assertThatThrownBy(several).isInstanceOf(CertificateTypeHandlerException.class);
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private ParsedCertificate parsedCertificate(String name) {
        return handler.parseCertificate(CvcFixtures.read(name)).orElseThrow();
    }

    private ParsedRequest parsedRequest(String name) {
        return handler.parseRequest(CvcFixtures.read(name)).orElseThrow();
    }
}

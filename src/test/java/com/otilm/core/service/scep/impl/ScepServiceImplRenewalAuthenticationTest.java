package com.otilm.core.service.scep.impl;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ScepException;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.api.model.core.protocol.ProtocolChallengeSource;
import com.otilm.api.model.core.scep.FailInfo;
import com.otilm.api.model.core.scep.MessageType;
import com.otilm.core.aop.AuditOperationOverride;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.service.CertificateEventHistoryInternalService;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.scep.message.ScepRequest;
import java.io.IOException;
import java.math.BigInteger;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.OffsetDateTime;
import java.util.Date;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link ScepServiceImpl#authenticateRenewal}, the positive renewal classification that decides whether
 * a request may enroll without the profile's challenge password. The waiver requires the request to prove possession of
 * an existing certificate's key (RFC 8894 §3.3.1.2), so an unresolvable or foreign signer certificate must never earn
 * it.
 */
class ScepServiceImplRenewalAuthenticationTest {

    private static final String SUBJECT_DN = "CN=renewal-client";
    private static final UUID RA_PROFILE_UUID = UUID.randomUUID();
    private static final String RA_PROFILE_NAME = "renewal-profile";
    private static final OffsetDateTime PROFILE_UPDATED_AT = OffsetDateTime.parse("2026-10-01T00:00:00Z");

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    private ScepServiceImpl service;
    private ScepProfile profile;
    private RaProfile raProfile;
    private RaProfileRepository raProfileRepository;
    private CertificateEventHistoryInternalService certificateHistory;
    private CertificateInternalService certificateService;
    private KeyPair clientKeyPair;
    private X509Certificate clientCertificate;

    @BeforeEach
    void configureRenewalServiceAndSigner() throws Exception {
        service = new ScepServiceImpl();
        profile = mock(ScepProfile.class);
        certificateService = mock(CertificateInternalService.class);

        raProfile = new RaProfile();
        raProfile.setUuid(RA_PROFILE_UUID);
        raProfile.setName(RA_PROFILE_NAME);
        raProfile.setAuthorityInstanceReferenceUuid(UUID.randomUUID());
        raProfileRepository = mock(RaProfileRepository.class);
        service.setRaProfileRepository(raProfileRepository);
        when(raProfileRepository.wasAuthorityBoundBeforeCertificate(eq(RA_PROFILE_UUID), any(), any()))
                .thenReturn(true);
        certificateHistory = mock(CertificateEventHistoryInternalService.class);
        service.setCertificateEventHistoryService(certificateHistory);
        when(certificateHistory.hasCompletedIssuance(any(), eq(RA_PROFILE_NAME))).thenReturn(true);

        ReflectionTestUtils.setField(service, "scepProfile", profile);
        ReflectionTestUtils.setField(service, "raProfile", raProfile);
        ReflectionTestUtils.setField(service, "certificateService", certificateService);

        when(profile.getRenewalThreshold()).thenReturn(30);

        clientKeyPair = generateRsaKeyPair();
        clientCertificate = selfSignedCertificate(clientKeyPair, SUBJECT_DN);
    }

    @AfterEach
    void clearRequestContext() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void returnsNoPredecessor_whenRequestHasNoSignerCertificate() throws Exception {
        // given
        ScepRequest request = mock(ScepRequest.class);
        when(request.getSignerCertificate()).thenReturn(null);

        // when
        Certificate predecessor = service.authenticateRenewal(request);

        // then
        assertThat(predecessor).isNull();
    }

    @Test
    void returnsNoPredecessor_whenSignerIsMissingFromInventory() throws Exception {
        // given
        when(certificateService.getCertificateEntityByFingerprint(any()))
                .thenThrow(new NotFoundException(Certificate.class, "fingerprint"));
        ScepRequest request = renewalRequest(SUBJECT_DN, true);

        // when
        Certificate predecessor = service.authenticateRenewal(request);

        // then
        assertThat(predecessor).isNull();
    }

    @Test
    void rejectsExplicitRenewal_whenSignerIsMissingFromInventory() throws Exception {
        // given
        when(certificateService.getCertificateEntityByFingerprint(any()))
                .thenThrow(new NotFoundException(Certificate.class, "fingerprint"));
        ScepRequest request = renewalRequest(SUBJECT_DN, true);
        when(request.getMessageType()).thenReturn(MessageType.RENEWAL_REQ);

        // when
        ThrowingCallable authenticate = () -> service.authenticateRenewal(request);

        // then
        assertThatThrownBy(authenticate)
                .isInstanceOfSatisfying(ScepException.class,
                        thrown -> assertThat(thrown.getFailInfo()).isEqualTo(FailInfo.BAD_REQUEST));
    }

    @Test
    void returnsNoPredecessor_whenImportedSignerWasNotIssuedThroughTheRaProfile() throws Exception {
        // given
        Certificate imported = inventoryCertificate(RA_PROFILE_UUID);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(imported);
        when(certificateHistory.hasCompletedIssuance(imported.getUuid(), RA_PROFILE_NAME)).thenReturn(false);
        ScepRequest request = renewalRequest(SUBJECT_DN, true);

        // when
        Certificate predecessor = service.authenticateRenewal(request);

        // then
        assertThat(predecessor).isNull();
    }

    @ParameterizedTest
    @EnumSource(value = MessageType.class, names = {"PKCS_REQ", "RENEWAL_REQ"})
    void returnsPredecessor_whenSignerHasMatchingIssuanceHistory(MessageType messageType) throws Exception {
        // given
        Certificate issued = inventoryCertificate(RA_PROFILE_UUID);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(issued);
        ScepRequest request = renewalRequest(SUBJECT_DN, true);
        when(request.getMessageType()).thenReturn(messageType);

        // when
        Certificate predecessor = service.authenticateRenewal(request);

        // then
        assertThat(predecessor).isSameAs(issued);
    }

    @Test
    void rejectsExplicitRenewal_whenTheRaProfileMovedToAnotherAuthority() throws Exception {
        // given
        Certificate issued = inventoryCertificate(RA_PROFILE_UUID);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(issued);
        raProfile.setAuthorityInstanceReferenceUuid(UUID.randomUUID());
        when(raProfileRepository
                .wasAuthorityBoundBeforeCertificate(RA_PROFILE_UUID, raProfile.getAuthorityInstanceReferenceUuid(),
                        issued.getUuid()))
                .thenReturn(false);
        ScepRequest request = renewalRequest(SUBJECT_DN, true);
        when(request.getMessageType()).thenReturn(MessageType.RENEWAL_REQ);

        // when
        ThrowingCallable authenticate = () -> service.authenticateRenewal(request);

        // then
        assertThatThrownBy(authenticate)
                .isInstanceOfSatisfying(ScepException.class,
                        thrown -> assertThat(thrown.getFailInfo()).isEqualTo(FailInfo.BAD_REQUEST));
    }

    @Test
    void failedSignatureVerification_rejectedWithBadMessageCheck() throws Exception {
        when(certificateService.getCertificateEntityByFingerprint(any()))
                .thenReturn(inventoryCertificate(RA_PROFILE_UUID));

        ScepException thrown = assertThrows(ScepException.class,
                () -> service.authenticateRenewal(renewalRequest(SUBJECT_DN, false)));
        assertEquals(FailInfo.BAD_MESSAGE_CHECK, thrown.getFailInfo());
    }

    @Test
    void recordsRequestAsTheAuditOperation_whenARenewalOnAManualApprovalProfileIsRejected() throws Exception {
        // given
        var auditOperationOverride = mock(AuditOperationOverride.class);
        service.setAuditOperationOverride(auditOperationOverride);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest()));
        when(profile.getChallengeSource()).thenReturn(ProtocolChallengeSource.CERTIFICATE_REGISTRATION);
        when(profile.getRequireManualApproval()).thenReturn(true);
        when(certificateService.getCertificateEntityByFingerprint(any()))
                .thenReturn(inventoryCertificate(RA_PROFILE_UUID));
        ScepRequest renewalWithBadSignature = renewalRequest(SUBJECT_DN, false);

        // when
        ThrowingCallable authenticate = () -> service.authenticateRenewal(renewalWithBadSignature);

        // then
        assertThatThrownBy(authenticate).isInstanceOf(ScepException.class);
        verify(auditOperationOverride).set(Operation.REQUEST);
    }

    /**
     * The signer certificate belongs to a different RA profile, so it is not entitled to this SCEP profile's enrollment
     * without the shared secret: renewal policy still applies, but the challenge password waiver is withheld.
     */
    @Test
    void returnsNoPredecessor_whenSignerBelongsToAnotherRaProfile() throws Exception {
        // given
        when(certificateService.getCertificateEntityByFingerprint(any()))
                .thenReturn(inventoryCertificate(UUID.randomUUID()));
        ScepRequest request = renewalRequest(SUBJECT_DN, true);

        // when
        Certificate predecessor = service.authenticateRenewal(request);

        // then
        assertThat(predecessor).isNull();
    }

    /**
     * The waiver must never be earned by a certificate that is no longer usable. With no renewal threshold configured —
     * the default — `checkRenewalTimeframe` skips its revoked/expired branch entirely, so the state gate has to stand
     * on its own.
     */
    @Test
    void revokedCertificate_isRejected_withDefaultRenewalThreshold() throws Exception {
        when(profile.getRenewalThreshold()).thenReturn(null);
        Certificate revoked = inventoryCertificate(RA_PROFILE_UUID);
        revoked.setState(CertificateState.REVOKED);
        revoked.setValidationStatus(CertificateValidationStatus.REVOKED);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(revoked);

        ScepException thrown = assertThrows(ScepException.class,
                () -> service.authenticateRenewal(renewalRequest(SUBJECT_DN, true)));
        assertEquals(FailInfo.BAD_REQUEST, thrown.getFailInfo());
    }

    @Test
    void expiredCertificate_isRejected_withDefaultRenewalThreshold() throws Exception {
        when(profile.getRenewalThreshold()).thenReturn(null);
        Certificate expired = inventoryCertificate(RA_PROFILE_UUID);
        expired.setValidationStatus(CertificateValidationStatus.EXPIRED);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(expired);

        assertThrows(ScepException.class, () -> service.authenticateRenewal(renewalRequest(SUBJECT_DN, true)));
    }

    @Test
    void returnsPredecessor_whenSignerIsHealthyAndThresholdIsDefault() throws Exception {
        // given
        when(profile.getRenewalThreshold()).thenReturn(null);
        Certificate issued = inventoryCertificate(RA_PROFILE_UUID);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(issued);
        ScepRequest request = renewalRequest(SUBJECT_DN, true);

        // when
        Certificate predecessor = service.authenticateRenewal(request);

        // then
        assertThat(predecessor).isSameAs(issued);
    }

    /**
     * A nullable validation status must not crash the renewal-window check on the configured-threshold branch: the
     * renewable-state gate lets a null status through, so the timeframe policy must not dereference it.
     */
    @Test
    void returnsPredecessor_whenSignerHasNoValidationStatus() throws Exception {
        // given
        Certificate uncheckedCertificate = inventoryCertificate(RA_PROFILE_UUID);
        uncheckedCertificate.setValidationStatus(null);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(uncheckedCertificate);
        ScepRequest request = renewalRequest(SUBJECT_DN, true);

        // when
        Certificate predecessor = service.authenticateRenewal(request);

        // then
        assertThat(predecessor).isSameAs(uncheckedCertificate);
    }

    /**
     * A validation status of FAILED means the platform could not reach a CRL or OCSP responder. That is not evidence
     * against the certificate, so the renewal is not rejected — but it is not evidence for it either, so the shared
     * secret is required instead of waived.
     */
    @Test
    void returnsNoPredecessor_whenSignerValidationIsInconclusive() throws Exception {
        // given
        Certificate unvalidated = inventoryCertificate(RA_PROFILE_UUID);
        unvalidated.setValidationStatus(CertificateValidationStatus.FAILED);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(unvalidated);
        ScepRequest request = renewalRequest(SUBJECT_DN, true);

        // when
        Certificate predecessor = service.authenticateRenewal(request);

        // then
        assertThat(predecessor).isNull();
    }

    @Test
    void certificateWithPendingIssue_isRejected() throws Exception {
        Certificate pending = inventoryCertificate(RA_PROFILE_UUID);
        pending.setState(CertificateState.PENDING_ISSUE);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(pending);

        assertThrows(ScepException.class, () -> service.authenticateRenewal(renewalRequest(SUBJECT_DN, true)));
    }

    @Test
    void certificateWithPendingRevoke_isRejected() throws Exception {
        Certificate pending = inventoryCertificate(RA_PROFILE_UUID);
        pending.setState(CertificateState.PENDING_REVOKE);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(pending);

        assertThrows(ScepException.class, () -> service.authenticateRenewal(renewalRequest(SUBJECT_DN, true)));
    }

    @Test
    void returnsNoPredecessor_whenSignerHasNoRaProfile() throws Exception {
        // given
        Certificate unassociated = inventoryCertificate(RA_PROFILE_UUID);
        unassociated.setRaProfileUuid(null);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(unassociated);
        ScepRequest request = renewalRequest(SUBJECT_DN, true);

        // when
        Certificate predecessor = service.authenticateRenewal(request);

        // then
        assertThat(predecessor).isNull();
    }

    /**
     * Pins the ordering the waiver rests on: possession of the key is proven before any state of the renewed
     * certificate is reported, so a client replaying a certificate it does not own learns nothing beyond the signature
     * failure.
     */
    @Test
    void archivedCertificateWithFailingSignature_reportsBadMessageCheck() throws Exception {
        Certificate archived = inventoryCertificate(RA_PROFILE_UUID);
        archived.setArchived(true);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(archived);

        ScepException thrown = assertThrows(ScepException.class,
                () -> service.authenticateRenewal(renewalRequest(SUBJECT_DN, false)));
        assertEquals(FailInfo.BAD_MESSAGE_CHECK, thrown.getFailInfo());
    }

    /** The signature must be verified against the signer certificate's key, not some other key. */
    @Test
    void signatureIsVerifiedAgainstTheSignerCertificateKey() throws Exception {
        when(certificateService.getCertificateEntityByFingerprint(any()))
                .thenReturn(inventoryCertificate(RA_PROFILE_UUID));
        ScepRequest request = renewalRequest(SUBJECT_DN, true);

        service.authenticateRenewal(request);

        ArgumentCaptor<PublicKey> verifiedKey = ArgumentCaptor.forClass(PublicKey.class);
        verify(request).verifySignature(verifiedKey.capture());
        assertEquals(clientCertificate.getPublicKey(), verifiedKey.getValue());
    }

    /**
     * A waived renewal must not be able to obtain names the renewed certificate does not already carry; asking for more
     * withholds the waiver, so the shared secret is required instead.
     */
    @ParameterizedTest
    @CsvSource(nullValues = "none",
            value = {
                    "none, extra.example.com",
                    "*.lab.example, device.lab.example",
                    "Device.lab.example, device.lab.example."})
    void returnsNoPredecessor_whenRequestAddsASan(String heldDns, String requestedDns) throws Exception {
        // given
        if (heldDns != null) {
            clientCertificate = selfSignedCertificate(clientKeyPair, SUBJECT_DN, dnsSan(heldDns));
        }
        when(certificateService.getCertificateEntityByFingerprint(any()))
                .thenReturn(inventoryCertificate(RA_PROFILE_UUID));
        ScepRequest request = renewalRequestWithSans(dnsSan(requestedDns));

        // when
        Certificate predecessor = service.authenticateRenewal(request);

        // then
        assertThat(predecessor).isNull();
    }

    @ParameterizedTest
    @CsvSource({
            "device.lab.example, device.lab.example",
            "Device.lab.example, device.lab.example",
            "device.lab.example, Device.lab.example",
            "*.Lab.example, *.lab.example"})
    void returnsPredecessor_whenRequestMatchesTheHeldDnsSan(String heldDns, String requestedDns) throws Exception {
        // given
        clientCertificate = selfSignedCertificate(clientKeyPair, SUBJECT_DN, dnsSan(heldDns));
        Certificate issued = inventoryCertificate(RA_PROFILE_UUID);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(issued);
        ScepRequest request = renewalRequestWithSans(dnsSan(requestedDns));

        // when
        Certificate predecessor = service.authenticateRenewal(request);

        // then
        assertThat(predecessor).isSameAs(issued);
    }

    @Test
    void returnsPredecessor_whenRequestAsksForAStrictSubsetOfHeldSans() throws Exception {
        // given
        var requestedName = new GeneralName(GeneralName.dNSName, "held.example.com");
        var omittedName = new GeneralName(GeneralName.dNSName, "omitted.example.com");
        GeneralNames heldSans = new GeneralNames(new GeneralName[]{requestedName, omittedName});
        clientCertificate = selfSignedCertificate(clientKeyPair, SUBJECT_DN, heldSans);
        Certificate issued = inventoryCertificate(RA_PROFILE_UUID);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(issued);
        ScepRequest request = renewalRequestWithSans(new GeneralNames(requestedName));

        // when
        Certificate predecessor = service.authenticateRenewal(request);

        // then
        assertThat(predecessor).isSameAs(issued);
    }

    /**
     * An IP address SAN must compare equal across the two sides, or the waiver is silently withheld from network
     * devices renewing on an address they already hold — and a renewal carries no challenge password to fall back on.
     */
    @Test
    void returnsPredecessor_whenRequestMatchesTheHeldIpAddressSan() throws Exception {
        // given
        GeneralNames heldSan = ipSan("192.168.0.1");
        clientCertificate = selfSignedCertificate(clientKeyPair, SUBJECT_DN, heldSan);
        Certificate issued = inventoryCertificate(RA_PROFILE_UUID);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(issued);
        ScepRequest request = renewalRequestWithSans(heldSan);

        // when
        Certificate predecessor = service.authenticateRenewal(request);

        // then
        assertThat(predecessor).isSameAs(issued);
    }

    @Test
    void returnsNoPredecessor_whenRequestAsksForAnUnheldIpAddressSan() throws Exception {
        // given
        clientCertificate = selfSignedCertificate(clientKeyPair, SUBJECT_DN, ipSan("192.168.0.1"));
        when(certificateService.getCertificateEntityByFingerprint(any()))
                .thenReturn(inventoryCertificate(RA_PROFILE_UUID));
        ScepRequest request = renewalRequestWithSans(ipSan("10.0.0.9"));

        // when
        Certificate predecessor = service.authenticateRenewal(request);

        // then
        assertThat(predecessor).isNull();
    }

    /** An unverifiable signature is a rejection, not a crash, and reports the integrity failure. */
    @Test
    void signatureVerificationError_rejectedWithBadMessageCheck() throws Exception {
        when(certificateService.getCertificateEntityByFingerprint(any()))
                .thenReturn(inventoryCertificate(RA_PROFILE_UUID));
        ScepRequest request = mock(ScepRequest.class);
        when(request.getSignerCertificate()).thenReturn(clientCertificate);
        when(request.verifySignature(any(PublicKey.class))).thenThrow(new CMSException("broken signature"));

        ScepException thrown = assertThrows(ScepException.class, () -> service.authenticateRenewal(request));
        assertEquals(FailInfo.BAD_MESSAGE_CHECK, thrown.getFailInfo());
    }

    @Test
    void rejectsWithBadMessageCheck_whenSignatureAlgorithmIsBeyondTheBounds() throws Exception {
        // given
        when(certificateService.getCertificateEntityByFingerprint(any()))
                .thenReturn(inventoryCertificate(RA_PROFILE_UUID));
        ScepRequest request = mock(ScepRequest.class);
        when(request.getSignerCertificate()).thenReturn(clientCertificate);
        when(request.verifySignature(any(PublicKey.class)))
                .thenThrow(new InvalidAlgorithmParameterException("the RSASSA-PSS salt length is out of range"));

        // when
        ThrowingCallable authenticate = () -> service.authenticateRenewal(request);

        // then
        assertThatThrownBy(authenticate)
                .isInstanceOfSatisfying(ScepException.class,
                        thrown -> assertThat(thrown.getFailInfo()).isEqualTo(FailInfo.BAD_MESSAGE_CHECK));
    }

    /** Names that cannot be read withhold the waiver rather than being assumed harmless. */
    @Test
    void returnsNoPredecessor_whenCertificationRequestIsUnreadable() throws Exception {
        // given
        when(certificateService.getCertificateEntityByFingerprint(any()))
                .thenReturn(inventoryCertificate(RA_PROFILE_UUID));
        JcaPKCS10CertificationRequest unreadable = mock(JcaPKCS10CertificationRequest.class);
        when(unreadable.getSubject()).thenReturn(new X500Name(SUBJECT_DN));
        when(unreadable.getEncoded()).thenThrow(new IOException("unreadable"));
        ScepRequest request = mock(ScepRequest.class);
        when(request.getSignerCertificate()).thenReturn(clientCertificate);
        when(request.getPkcs10Request()).thenReturn(unreadable);
        when(request.verifySignature(any(PublicKey.class))).thenReturn(true);

        // when
        Certificate predecessor = service.authenticateRenewal(request);

        // then
        assertThat(predecessor).isNull();
    }

    @Test
    void archivedCertificate_isRejected() throws Exception {
        Certificate archived = inventoryCertificate(RA_PROFILE_UUID);
        archived.setArchived(true);
        when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(archived);

        assertThrows(ScepException.class, () -> service.authenticateRenewal(renewalRequest(SUBJECT_DN, true)));
    }

    @Test
    void subjectDnMismatch_isRejected() throws Exception {
        when(certificateService.getCertificateEntityByFingerprint(any()))
                .thenReturn(inventoryCertificate(RA_PROFILE_UUID));

        assertThrows(ScepException.class, () -> service.authenticateRenewal(renewalRequest("CN=somebody-else", true)));
    }

    // ── ValidityPeriod ────────────────────────────────────────────────────────

    @Nested
    class ValidityPeriod {

        @ParameterizedTest
        @EnumSource(value = CertificateValidationStatus.class, names = {"VALID", "NOT_CHECKED"})
        void rejectsWithBadRequest_whenCertificateHasExpiredButItsRecordedStatusHasNot(
                CertificateValidationStatus staleStatus) throws Exception {
            // given
            Certificate expired = inventoryCertificate(RA_PROFILE_UUID);
            expired.setNotAfter(daysFromNow(-1));
            expired.setValidationStatus(staleStatus);
            when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(expired);
            ScepRequest request = renewalRequest(SUBJECT_DN, true);

            // when
            ThrowingCallable authenticate = () -> service.authenticateRenewal(request);

            // then
            assertThatThrownBy(authenticate)
                    .isInstanceOfSatisfying(ScepException.class,
                            thrown -> assertThat(thrown.getFailInfo()).isEqualTo(FailInfo.BAD_REQUEST))
                    .hasMessageContaining("expired");
        }

        @Test
        void rejectsWithBadRequest_whenCertificateIsNotYetValid() throws Exception {
            // given
            Certificate notYetValid = inventoryCertificate(RA_PROFILE_UUID);
            notYetValid.setNotBefore(daysFromNow(1));
            when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(notYetValid);
            ScepRequest request = renewalRequest(SUBJECT_DN, true);

            // when
            ThrowingCallable authenticate = () -> service.authenticateRenewal(request);

            // then
            assertThatThrownBy(authenticate)
                    .isInstanceOfSatisfying(ScepException.class,
                            thrown -> assertThat(thrown.getFailInfo()).isEqualTo(FailInfo.BAD_REQUEST))
                    .hasMessageContaining("not yet valid");
        }

        @Test
        void rejectsWithBadRequest_whenCertificateHasNoNotBefore() throws Exception {
            // given
            Certificate withoutNotBefore = inventoryCertificate(RA_PROFILE_UUID);
            withoutNotBefore.setNotBefore(null);
            when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(withoutNotBefore);
            ScepRequest request = renewalRequest(SUBJECT_DN, true);

            // when
            ThrowingCallable authenticate = () -> service.authenticateRenewal(request);

            // then
            assertThatThrownBy(authenticate)
                    .isInstanceOfSatisfying(ScepException.class,
                            thrown -> assertThat(thrown.getFailInfo()).isEqualTo(FailInfo.BAD_REQUEST))
                    .hasMessageContaining("no validity period");
        }

        @Test
        void rejectsWithBadRequest_whenCertificateHasNoNotAfter() throws Exception {
            // given
            Certificate withoutNotAfter = inventoryCertificate(RA_PROFILE_UUID);
            withoutNotAfter.setNotAfter(null);
            when(certificateService.getCertificateEntityByFingerprint(any())).thenReturn(withoutNotAfter);
            ScepRequest request = renewalRequest(SUBJECT_DN, true);

            // when
            ThrowingCallable authenticate = () -> service.authenticateRenewal(request);

            // then
            assertThatThrownBy(authenticate)
                    .isInstanceOfSatisfying(ScepException.class,
                            thrown -> assertThat(thrown.getFailInfo()).isEqualTo(FailInfo.BAD_REQUEST))
                    .hasMessageContaining("no validity period");
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Date daysFromNow(long days) {
        return new Date(System.currentTimeMillis() + days * 24 * 3600 * 1000);
    }

    private Certificate inventoryCertificate(UUID raProfileUuid) {
        X509CertificateEntity certificate = aCertificate()
                .withUuid(UUID.randomUUID())
                .withSubjectDn(SUBJECT_DN)
                .withState(CertificateState.ISSUED)
                .withValidationStatus(CertificateValidationStatus.VALID)
                .withRaProfileUuid(raProfileUuid)
                .build();
        certificate.setCreated(PROFILE_UPDATED_AT.plusMinutes(1));
        // 10 days left of a 40-day validity: inside the profile's 30-day renewal threshold.
        certificate.setNotBefore(new Date(System.currentTimeMillis() - 30L * 24 * 3600 * 1000));
        certificate.setNotAfter(new Date(System.currentTimeMillis() + 10L * 24 * 3600 * 1000));
        return certificate;
    }

    private ScepRequest renewalRequest(String csrSubjectDn, boolean signatureVerifies) throws Exception {
        ScepRequest request = mock(ScepRequest.class);
        when(request.getSignerCertificate()).thenReturn(clientCertificate);
        when(request.getPkcs10Request()).thenReturn(certificationRequest(csrSubjectDn, (GeneralNames) null));
        when(request.verifySignature(any(PublicKey.class))).thenReturn(signatureVerifies);
        return request;
    }

    private ScepRequest renewalRequestWithSans(GeneralNames sans) throws Exception {
        ScepRequest request = mock(ScepRequest.class);
        when(request.getSignerCertificate()).thenReturn(clientCertificate);
        when(request.getPkcs10Request()).thenReturn(certificationRequest(SUBJECT_DN, sans));
        when(request.verifySignature(any(PublicKey.class))).thenReturn(true);
        return request;
    }

    private JcaPKCS10CertificationRequest certificationRequest(String subjectDn, GeneralNames sans) throws Exception {
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(clientKeyPair.getPrivate());
        JcaPKCS10CertificationRequestBuilder builder = new JcaPKCS10CertificationRequestBuilder(new X500Name(subjectDn),
                clientKeyPair.getPublic());
        if (sans != null) {
            ExtensionsGenerator extensions = new ExtensionsGenerator();
            extensions.addExtension(Extension.subjectAlternativeName, false, sans);
            builder.addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, extensions.generate());
        }
        return new JcaPKCS10CertificationRequest(builder.build(signer));
    }

    private static GeneralNames dnsSan(String dnsName) {
        return new GeneralNames(new GeneralName(GeneralName.dNSName, dnsName));
    }

    private static GeneralNames ipSan(String ipAddress) {
        return new GeneralNames(new GeneralName(GeneralName.iPAddress, ipAddress));
    }

    private static KeyPair generateRsaKeyPair() throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        return keyPairGenerator.generateKeyPair();
    }

    private static X509Certificate selfSignedCertificate(KeyPair keyPair, String subjectDn) throws Exception {
        return selfSignedCertificate(keyPair, subjectDn, (GeneralNames) null);
    }

    private static X509Certificate selfSignedCertificate(KeyPair keyPair, String subjectDn, GeneralNames sans)
            throws Exception {
        X500Name dn = new X500Name(subjectDn);
        Date notBefore = new Date(System.currentTimeMillis() - 60_000L);
        Date notAfter = new Date(System.currentTimeMillis() + 3_600_000L);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(dn,
                BigInteger.valueOf(System.currentTimeMillis()), notBefore, notAfter, dn, keyPair.getPublic());
        if (sans != null) {
            builder.addExtension(Extension.subjectAlternativeName, false, sans);
        }
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(keyPair.getPrivate());
        return new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .getCertificate(builder.build(signer));
    }
}

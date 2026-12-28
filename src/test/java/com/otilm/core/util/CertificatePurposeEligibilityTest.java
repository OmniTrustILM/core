package com.otilm.core.util;

import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.core.certificate.CertificateKeyUsage;
import com.otilm.api.model.core.certificate.CertificateSubjectType;
import com.otilm.api.model.core.oid.SystemOid;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.model.crypto.CryptographicKeyItemModelFixtures;
import com.otilm.core.model.crypto.CryptographicKeyItemOperationModel;
import com.otilm.core.model.signing.CertificatePurposeRequirements;
import com.otilm.core.model.signing.SigningCertificate;
import com.otilm.core.model.signing.SigningCertificateBuilder;
import com.otilm.core.util.builders.CertificateBuilder;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static com.otilm.core.util.CertificateTestData.DOCUMENT_SIGNING_OID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The certificate-purpose rule for the content- and raw-signing workflows.
 */
class CertificatePurposeEligibilityTest {

    private static final String EMAIL_PROTECTION_OID = "1.3.6.1.5.5.7.3.4";

    private static final List<CryptographicKeyItemOperationModel> SIGNING_KEY_ITEMS = List
            .of(CryptographicKeyItemModelFixtures.activeSigningPrivateKey(KeyAlgorithm.RSA),
                    CryptographicKeyItemModelFixtures.publicKey(KeyAlgorithm.RSA));

    // ── the default rule ─────────────────────────────────────────────────────

    @ParameterizedTest
    @EnumSource(value = SigningWorkflowType.class,
            names = {"DOCUMENT_SIGNING", "CODE_SIGNING", "CUSTOM_SIGNING", "RAW_SIGNING"})
    void acceptsTheCertificate_whenItCarriesDigitalSignatureAlone(SigningWorkflowType workflowType) {
        // given
        SigningCertificate certificate = aCertificate(CertificateKeyUsage.DIGITAL_SIGNATURE);

        // when
        boolean acceptable = isAcceptable(certificate, workflowType, CertificatePurposeRequirements.NONE);

        // then
        assertThat(acceptable).isTrue();
    }

    @ParameterizedTest
    @EnumSource(value = SigningWorkflowType.class,
            names = {"DOCUMENT_SIGNING", "CODE_SIGNING", "CUSTOM_SIGNING", "RAW_SIGNING"})
    void acceptsTheCertificate_whenItCarriesNonRepudiationAlone(SigningWorkflowType workflowType) {
        // given
        // ETSI EN 319 412-2: qualified signing certificates commonly carry nonRepudiation and nothing else.
        SigningCertificate certificate = aCertificate(CertificateKeyUsage.NON_REPUDIATION);

        // when
        boolean acceptable = isAcceptable(certificate, workflowType, CertificatePurposeRequirements.NONE);

        // then
        assertThat(acceptable).isTrue();
    }

    @ParameterizedTest
    @EnumSource(value = SigningWorkflowType.class,
            names = {"DOCUMENT_SIGNING", "CODE_SIGNING", "CUSTOM_SIGNING", "RAW_SIGNING"})
    void refusesTheCertificate_whenItCarriesNoKeyUsageExtension(SigningWorkflowType workflowType) {
        // given
        SigningCertificate certificate = aCertificate();

        // when
        boolean acceptable = isAcceptable(certificate, workflowType, CertificatePurposeRequirements.NONE);

        // then
        assertThat(acceptable).isFalse();
    }

    @ParameterizedTest
    @EnumSource(value = SigningWorkflowType.class,
            names = {"DOCUMENT_SIGNING", "CODE_SIGNING", "CUSTOM_SIGNING", "RAW_SIGNING"})
    void refusesTheCertificate_whenItsKeyUsageCannotSign(SigningWorkflowType workflowType) {
        // given
        SigningCertificate certificate = aCertificate(CertificateKeyUsage.KEY_ENCIPHERMENT);

        // when
        boolean acceptable = isAcceptable(certificate, workflowType, CertificatePurposeRequirements.NONE);

        // then
        assertThat(acceptable).isFalse();
    }

    @Test
    void acceptsTheCertificate_whenItIsASelfSignedEndEntity() {
        // given
        SigningCertificate certificate = SigningCertificateBuilder
                .aSigningCertificate()
                .keyUsage(CertificateKeyUsage.DIGITAL_SIGNATURE)
                .extendedKeyUsageOids(List.of())
                .subjectType(CertificateSubjectType.SELF_SIGNED_END_ENTITY)
                .build();

        // when
        boolean acceptable = isAcceptable(certificate, SigningWorkflowType.DOCUMENT_SIGNING,
                CertificatePurposeRequirements.NONE);

        // then
        assertThat(acceptable).isTrue();
    }

    @ParameterizedTest
    @EnumSource(value = CertificateSubjectType.class, names = {"ROOT_CA", "INTERMEDIATE_CA"})
    void refusesTheCertificate_whenItBelongsToACa(CertificateSubjectType subjectType) {
        // given
        SigningCertificate certificate = SigningCertificateBuilder
                .aSigningCertificate()
                .keyUsage(CertificateKeyUsage.DIGITAL_SIGNATURE)
                .extendedKeyUsageOids(List.of())
                .subjectType(subjectType)
                .build();

        // when
        boolean acceptable = isAcceptable(certificate, SigningWorkflowType.DOCUMENT_SIGNING,
                CertificatePurposeRequirements.NONE);

        // then
        assertThat(acceptable).isFalse();
    }

    @Test
    void leavesTheTimestampingRuleAlone() {
        SigningCertificate tsaCertificateWithoutKeyUsage = SigningCertificateBuilder.valid();

        assertThat(isAcceptable(tsaCertificateWithoutKeyUsage, SigningWorkflowType.TIMESTAMPING,
                CertificatePurposeRequirements.NONE)).isTrue();
    }

    @ParameterizedTest
    @EnumSource(value = SigningWorkflowType.class,
            names = {"DOCUMENT_SIGNING", "CODE_SIGNING", "CUSTOM_SIGNING", "RAW_SIGNING"})
    void refusesTheCertificate_whenTimestampingIsItsOnlyExtendedKeyUsage(SigningWorkflowType workflowType) {
        // given
        // RFC 3161 reserves this certificate for a TSA, so it may not sign content.
        SigningCertificate certificate = aSigningCertificateWithEku(SystemOid.TIME_STAMPING.getOid());

        // when
        boolean acceptable = isAcceptable(certificate, workflowType, CertificatePurposeRequirements.NONE);

        // then
        assertThat(acceptable).isFalse();
    }

    @Test
    void acceptsTheCertificate_whenItCarriesTimestampingAlongsideAnotherPurpose() {
        // given
        SigningCertificate certificate = aSigningCertificateWithEku(SystemOid.TIME_STAMPING.getOid(),
                DOCUMENT_SIGNING_OID);

        // when
        boolean acceptable = isAcceptable(certificate, SigningWorkflowType.DOCUMENT_SIGNING,
                CertificatePurposeRequirements.NONE);

        // then
        assertThat(acceptable).isTrue();
    }

    // ── constraint construction ──────────────────────────────────────────────

    @Test
    void aNullRequiredOidCollectionYieldsTheDefaultPurposeRule() {
        assertThat(CertificatePurposeRequirements.of(false, null)).isEqualTo(CertificatePurposeRequirements.NONE);
    }

    @Test
    void theRequiredOidSetIsCopiedAndUnmodifiable() {
        List<String> mutable = new ArrayList<>(List.of(DOCUMENT_SIGNING_OID));

        CertificatePurposeRequirements purpose = CertificatePurposeRequirements.of(false, mutable);
        mutable.clear();

        Set<String> requiredOids = purpose.requiredExtendedKeyUsageOids();

        assertThat(requiredOids).containsExactly(DOCUMENT_SIGNING_OID);
        assertThatThrownBy(() -> requiredOids.add("1.2.3")).isInstanceOf(UnsupportedOperationException.class);
    }

    // ── requireNonRepudiation ────────────────────────────────────────────────

    @Test
    void refusesDigitalSignatureAlone_whenTheProfileDemandsNonRepudiation() {
        // given
        SigningCertificate certificate = aCertificate(CertificateKeyUsage.DIGITAL_SIGNATURE);
        CertificatePurposeRequirements purpose = requireNonRepudiation();

        // when
        boolean acceptable = isAcceptable(certificate, SigningWorkflowType.DOCUMENT_SIGNING, purpose);

        // then
        assertThat(acceptable).isFalse();
    }

    @Test
    void acceptsNonRepudiation_whenTheProfileDemandsIt() {
        // given
        SigningCertificate certificate = aCertificate(CertificateKeyUsage.NON_REPUDIATION);
        CertificatePurposeRequirements purpose = requireNonRepudiation();

        // when
        boolean acceptable = isAcceptable(certificate, SigningWorkflowType.DOCUMENT_SIGNING, purpose);

        // then
        assertThat(acceptable).isTrue();
    }

    @Test
    void acceptsBothBits_whenTheProfileDemandsNonRepudiation() {
        // given
        SigningCertificate certificate = aCertificate(CertificateKeyUsage.DIGITAL_SIGNATURE,
                CertificateKeyUsage.NON_REPUDIATION);
        CertificatePurposeRequirements purpose = requireNonRepudiation();

        // when
        boolean acceptable = isAcceptable(certificate, SigningWorkflowType.DOCUMENT_SIGNING, purpose);

        // then
        assertThat(acceptable).isTrue();
    }

    // ── requiredExtendedKeyUsageOids ─────────────────────────────────────────

    @Test
    void acceptsTheCertificate_whenItCarriesEveryRequiredOid() {
        // given
        SigningCertificate certificate = aSigningCertificateWithEku(DOCUMENT_SIGNING_OID, EMAIL_PROTECTION_OID);
        CertificatePurposeRequirements purpose = requireExtendedKeyUsage(DOCUMENT_SIGNING_OID);

        // when
        boolean acceptable = isAcceptable(certificate, SigningWorkflowType.DOCUMENT_SIGNING, purpose);

        // then
        assertThat(acceptable).isTrue();
    }

    @Test
    void refusesTheCertificate_whenOneRequiredOidIsMissing() {
        // given
        SigningCertificate certificate = aSigningCertificateWithEku(DOCUMENT_SIGNING_OID);
        CertificatePurposeRequirements purpose = requireExtendedKeyUsage(DOCUMENT_SIGNING_OID, EMAIL_PROTECTION_OID);

        // when
        boolean acceptable = isAcceptable(certificate, SigningWorkflowType.DOCUMENT_SIGNING, purpose);

        // then
        assertThat(acceptable).isFalse();
    }

    @Test
    void refusesTheCertificate_whenItCarriesNoExtendedKeyUsageAtAll() {
        // given
        SigningCertificate certificate = aSigningCertificateWithEku();
        CertificatePurposeRequirements purpose = requireExtendedKeyUsage(DOCUMENT_SIGNING_OID);

        // when
        boolean acceptable = isAcceptable(certificate, SigningWorkflowType.DOCUMENT_SIGNING, purpose);

        // then
        assertThat(acceptable).isFalse();
    }

    @Test
    void ignoresExtendedKeyUsage_whenTheProfileRequiresNoOid() {
        // given
        SigningCertificate certificate = aSigningCertificateWithEku();

        // when
        boolean acceptable = isAcceptable(certificate, SigningWorkflowType.DOCUMENT_SIGNING,
                CertificatePurposeRequirements.NONE);

        // then
        assertThat(acceptable).isTrue();
    }

    // ── describing why a certificate was refused ─────────────────────────────

    @Test
    void namesTheDemandedKeyUsage_whenTheCertificateLacksIt() {
        // given
        Certificate certificate = aCertificateEntity(CertificateKeyUsage.DIGITAL_SIGNATURE);
        CertificatePurposeRequirements purpose = requireNonRepudiation();

        // when
        Optional<String> mismatch = CertificateEligibilityUtil
                .describeSigningPurposeMismatch(certificate, SigningWorkflowType.DOCUMENT_SIGNING, purpose);

        // then
        assertThat(mismatch).hasValueSatisfying(reason -> assertThat(reason).contains("nonRepudiation"));
    }

    @Test
    void namesTheMissingOids_whenTheCertificateLacksARequiredExtendedKeyUsage() {
        // given
        Certificate certificate = aCertificateEntity(CertificateKeyUsage.DIGITAL_SIGNATURE, DOCUMENT_SIGNING_OID);
        CertificatePurposeRequirements purpose = requireExtendedKeyUsage(EMAIL_PROTECTION_OID);

        // when
        Optional<String> mismatch = CertificateEligibilityUtil
                .describeSigningPurposeMismatch(certificate, SigningWorkflowType.DOCUMENT_SIGNING, purpose);

        // then
        assertThat(mismatch).hasValueSatisfying(reason -> assertThat(reason).contains(EMAIL_PROTECTION_OID));
    }

    @Test
    void namesTheEndEntityRequirement_whenTheCertificateBelongsToACa() {
        // given
        Certificate certificate = aCertificateEntity(CertificateKeyUsage.DIGITAL_SIGNATURE);
        certificate.setSubjectType(CertificateSubjectType.INTERMEDIATE_CA);

        // when
        Optional<String> mismatch = CertificateEligibilityUtil
                .describeSigningPurposeMismatch(certificate, SigningWorkflowType.DOCUMENT_SIGNING,
                        CertificatePurposeRequirements.NONE);

        // then
        assertThat(mismatch).hasValueSatisfying(reason -> assertThat(reason).contains("end entity"));
    }

    @Test
    void describesNoMismatch_whenTheCertificateIsAcceptable() {
        // given
        Certificate certificate = aCertificateEntity(CertificateKeyUsage.NON_REPUDIATION, DOCUMENT_SIGNING_OID);
        CertificatePurposeRequirements purpose = requireNonRepudiation();

        // when
        Optional<String> mismatch = CertificateEligibilityUtil
                .describeSigningPurposeMismatch(certificate, SigningWorkflowType.DOCUMENT_SIGNING, purpose);

        // then
        assertThat(mismatch).isEmpty();
    }

    @Test
    void describesNoMismatchForTimestamping() {
        Certificate certificate = aCertificateEntity(CertificateKeyUsage.KEY_ENCIPHERMENT);

        assertThat(CertificateEligibilityUtil
                .describeSigningPurposeMismatch(certificate, SigningWorkflowType.TIMESTAMPING,
                        CertificatePurposeRequirements.NONE))
                .isEmpty();
    }

    @Test
    void namesTheTimestampingCertificate_whenTimestampingIsItsOnlyExtendedKeyUsage() {
        // given
        Certificate certificate = aCertificateEntity(CertificateKeyUsage.DIGITAL_SIGNATURE,
                SystemOid.TIME_STAMPING.getOid());

        // when
        Optional<String> mismatch = CertificateEligibilityUtil
                .describeSigningPurposeMismatch(certificate, SigningWorkflowType.DOCUMENT_SIGNING,
                        CertificatePurposeRequirements.NONE);

        // then
        assertThat(mismatch).hasValueSatisfying(reason -> assertThat(reason).contains("timestamping certificate"));
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    private static Certificate aCertificateEntity(CertificateKeyUsage keyUsage, String... extendedKeyUsageOids) {
        X509CertificateEntity certificate = CertificateBuilder.aCertificate().build();
        certificate.setUsage(List.of(keyUsage));
        certificate
                .setExtendedKeyUsage(extendedKeyUsageOids.length == 0
                        ? null
                        : MetaDefinitions.serializeArrayString(List.of(extendedKeyUsageOids)));
        return certificate;
    }

    private static boolean isAcceptable(SigningCertificate certificate, SigningWorkflowType workflowType,
            CertificatePurposeRequirements purpose) {
        return CertificateEligibilityUtil
                .isCertificateDigitalSigningAcceptable(certificate, SIGNING_KEY_ITEMS, workflowType, false, purpose);
    }

    private static SigningCertificate aCertificate(CertificateKeyUsage... keyUsages) {
        return SigningCertificateBuilder
                .aSigningCertificate()
                .keyUsage(keyUsages)
                .extendedKeyUsageOids(List.of())
                .build();
    }

    private static SigningCertificate aSigningCertificateWithEku(String... oids) {
        return SigningCertificateBuilder
                .aSigningCertificate()
                .keyUsage(CertificateKeyUsage.DIGITAL_SIGNATURE)
                .extendedKeyUsageOids(List.of(oids))
                .build();
    }

    private static CertificatePurposeRequirements requireNonRepudiation() {
        return new CertificatePurposeRequirements(true, Set.of());
    }

    private static CertificatePurposeRequirements requireExtendedKeyUsage(String... oids) {
        return new CertificatePurposeRequirements(false, Set.of(oids));
    }
}

package com.otilm.core.util;

import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.core.certificate.CertificateKeyUsage;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateSubjectType;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.cryptography.key.KeyState;
import com.otilm.api.model.core.cryptography.key.KeyUsage;
import com.otilm.api.model.core.oid.OidCategory;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.TokenInstanceReference;
import com.otilm.core.dao.entity.TokenProfile;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.model.crypto.CryptographicKeyItemOperationModel;
import com.otilm.core.model.crypto.RemoteKeyReference;
import com.otilm.core.model.signing.CertificatePurposeRequirements;
import com.otilm.core.model.signing.SigningCertificate;
import com.otilm.core.oid.OidHandler;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CryptographicKeyBuilder.aCryptographicKey;
import static com.otilm.core.util.builders.CryptographicKeyItemBuilder.aKeyItem;
import static org.assertj.core.api.Assertions.assertThat;

class CertificateEligibilityUtilTest {

    @BeforeAll
    static void initOidHandler() {
        // Seed the cache with an empty map so the class can be loaded outside a Spring context.
        for (OidCategory category : OidCategory.values()) {
            if (OidHandler.getOidCache(category) == null) {
                OidHandler.cacheOidCategory(category, new HashMap<>());
            }
        }
    }

    @ParameterizedTest
    @MethodSource("com.otilm.core.util.CertificateTestData#provideCmpAcceptableTestData")
    void testIsCertificateCmpAcceptable(String testCaseName, List<CertificateTestData.KeyItemData> publicKeys,
            List<CertificateTestData.KeyItemData> privateKeys, CertificateState certificateState,
            CertificateValidationStatus validationStatus, boolean archived, boolean expectedResult) {
        X509CertificateEntity certificate = aCertificate()
                .withState(certificateState)
                .withValidationStatus(validationStatus)
                .withArchived(archived)
                .build();

        if (!publicKeys.isEmpty() || !privateKeys.isEmpty()) {
            CryptographicKey key = new CryptographicKey();
            Set<CryptographicKeyItem> items = new HashSet<>();
            for (CertificateTestData.KeyItemData keyData : publicKeys) {
                CryptographicKeyItem item = new CryptographicKeyItem();
                item.setType(keyData.type());
                item.setKeyAlgorithm(keyData.algorithm());
                item.setUsage(keyData.usage());
                item.setState(keyData.state());
                item.setKey(key);
                items.add(item);
            }
            for (CertificateTestData.KeyItemData keyData : privateKeys) {
                CryptographicKeyItem item = new CryptographicKeyItem();
                item.setType(keyData.type());
                item.setKeyAlgorithm(keyData.algorithm());
                item.setUsage(keyData.usage());
                item.setState(keyData.state());
                item.setKey(key);
                items.add(item);
            }
            key.setItems(items);
            certificate.setKey(key);
        }

        Assertions
                .assertEquals(expectedResult, CertificateEligibilityUtil.isCertificateCmpAcceptable(certificate),
                        "Test case '" + testCaseName + "' failed");
    }

    @ParameterizedTest
    @MethodSource("com.otilm.core.util.CertificateTestData#provideScepCaCertificateTestData")
    void testIsCertificateScepCaCertAcceptable(String testCaseName, List<CertificateTestData.KeyItemData> publicKeys,
            List<CertificateTestData.KeyItemData> privateKeys, CertificateState certificateState,
            CertificateValidationStatus validationStatus, boolean archived, boolean intuneEnabled,
            boolean expectedResult) {
        X509CertificateEntity certificate = aCertificate()
                .withState(certificateState)
                .withValidationStatus(validationStatus)
                .withArchived(archived)
                .build();

        if (!publicKeys.isEmpty() || !privateKeys.isEmpty()) {
            CryptographicKey key = new CryptographicKey();
            Set<CryptographicKeyItem> items = new HashSet<>();
            for (CertificateTestData.KeyItemData keyData : publicKeys) {
                CryptographicKeyItem item = new CryptographicKeyItem();
                item.setType(keyData.type());
                item.setKeyAlgorithm(keyData.algorithm());
                item.setUsage(keyData.usage());
                item.setState(keyData.state());
                item.setKey(key);
                items.add(item);
            }
            for (CertificateTestData.KeyItemData keyData : privateKeys) {
                CryptographicKeyItem item = new CryptographicKeyItem();
                item.setType(keyData.type());
                item.setKeyAlgorithm(keyData.algorithm());
                item.setUsage(keyData.usage());
                item.setState(keyData.state());
                item.setKey(key);
                items.add(item);
            }
            key.setItems(items);
            certificate.setKey(key);
        }

        Assertions
                .assertEquals(expectedResult,
                        CertificateEligibilityUtil.isCertificateScepCaCertAcceptable(certificate, intuneEnabled),
                        "Test case '" + testCaseName + "' failed");
    }

    @ParameterizedTest
    @MethodSource("com.otilm.core.util.CertificateTestData#provideDigitalSigningAcceptableTestData")
    void testIsCertificateDigitalSigningAcceptable(String testCaseName,
            List<CertificateTestData.KeyItemData> publicKeys, List<CertificateTestData.KeyItemData> privateKeys,
            CertificateState certificateState, CertificateValidationStatus validationStatus, boolean archived,
            boolean withTokenProfile, boolean withTokenInstanceReference, List<String> extendedKeyUsages,
            boolean extendedKeyUsageCritical, SigningWorkflowType workflowType, boolean qualifiedTimestamp,
            Boolean qcCompliance, boolean expectedResult) {
        X509CertificateEntity certificate = aCertificate()
                .withState(certificateState)
                .withValidationStatus(validationStatus)
                .withArchived(archived)
                .build();

        if (!extendedKeyUsages.isEmpty()) {
            certificate.setExtendedKeyUsage(MetaDefinitions.serializeArrayString(extendedKeyUsages));
        }
        certificate.setExtendedKeyUsageCritical(extendedKeyUsageCritical);
        if (qcCompliance != null) {
            certificate.setQcCompliance(qcCompliance);
        }

        if (!publicKeys.isEmpty() || !privateKeys.isEmpty()) {
            CryptographicKey key = new CryptographicKey();
            Set<CryptographicKeyItem> items = new HashSet<>();
            for (CertificateTestData.KeyItemData keyData : publicKeys) {
                CryptographicKeyItem item = new CryptographicKeyItem();
                item.setType(keyData.type());
                item.setKeyAlgorithm(keyData.algorithm());
                item.setUsage(keyData.usage());
                item.setState(keyData.state());
                item.setKey(key);
                items.add(item);
            }
            for (CertificateTestData.KeyItemData keyData : privateKeys) {
                CryptographicKeyItem item = new CryptographicKeyItem();
                item.setType(keyData.type());
                item.setKeyAlgorithm(keyData.algorithm());
                item.setUsage(keyData.usage());
                item.setState(keyData.state());
                item.setKey(key);
                items.add(item);
            }
            key.setItems(items);
            if (withTokenProfile) {
                key.setTokenProfile(new TokenProfile());
            }
            if (withTokenInstanceReference) {
                key.setTokenInstanceReference(new TokenInstanceReference());
            }
            certificate.setKey(key);
        }

        certificate.setUsage(List.of(CertificateKeyUsage.DIGITAL_SIGNATURE));

        Assertions
                .assertEquals(expectedResult,
                        CertificateEligibilityUtil
                                .isCertificateDigitalSigningAcceptable(certificate, workflowType, qualifiedTimestamp,
                                        CertificatePurposeRequirements.NONE),
                        "Test case '" + testCaseName + "' failed");
    }

    @ParameterizedTest
    @MethodSource("com.otilm.core.util.CertificateTestData#provideDigitalSigningAcceptableTestData")
    void testIsCertificateDigitalSigningAcceptable_recordOverload(String testCaseName,
            List<CertificateTestData.KeyItemData> publicKeys, List<CertificateTestData.KeyItemData> privateKeys,
            CertificateState certificateState, CertificateValidationStatus validationStatus, boolean archived,
            boolean withTokenProfile, boolean withTokenInstanceReference, List<String> extendedKeyUsages,
            boolean extendedKeyUsageCritical, SigningWorkflowType workflowType, boolean qualifiedTimestamp,
            Boolean qcCompliance, boolean expectedResult) {
        boolean hasKey = !publicKeys.isEmpty() || !privateKeys.isEmpty();

        List<CryptographicKeyItemOperationModel> keyItems = new ArrayList<>();
        for (CertificateTestData.KeyItemData keyData : publicKeys) {
            keyItems.add(toKeyItemModel(keyData));
        }
        for (CertificateTestData.KeyItemData keyData : privateKeys) {
            keyItems.add(toKeyItemModel(keyData));
        }

        SigningCertificate certificate = new SigningCertificate(UUID.randomUUID(), "cn", archived, certificateState,
                validationStatus, List.copyOf(extendedKeyUsages), extendedKeyUsageCritical, qcCompliance,
                hasKey ? UUID.randomUUID() : null, (hasKey && withTokenProfile) ? UUID.randomUUID() : null,
                (hasKey && withTokenInstanceReference) ? UUID.randomUUID() : null,
                keyItems.stream().map(CryptographicKeyItemOperationModel::keyItemUuid).toList(),
                CertificateKeyUsage.DIGITAL_SIGNATURE.getBit(), CertificateSubjectType.END_ENTITY);

        Assertions
                .assertEquals(expectedResult,
                        CertificateEligibilityUtil
                                .isCertificateDigitalSigningAcceptable(certificate, keyItems, workflowType,
                                        qualifiedTimestamp, CertificatePurposeRequirements.NONE),
                        "Test case '" + testCaseName + "' failed");
    }

    private static CryptographicKeyItemOperationModel toKeyItemModel(CertificateTestData.KeyItemData keyData) {
        RemoteKeyReference reference = new RemoteKeyReference.UuidReference(UUID.randomUUID());
        return new CryptographicKeyItemOperationModel(UUID.randomUUID(), true, keyData.algorithm(), keyData.state(),
                keyData.type(), keyData.usage(), null, reference, UUID.randomUUID(), UUID.randomUUID(),
                UUID.randomUUID(), null, null, UUID.randomUUID(), UUID.randomUUID());
    }

    // ── CvcCertificates ───────────────────────────────────────────────────────
    @Nested
    class CvcCertificates {

        @Test
        void refusesTheCertificateAsScepCa_whenItIsACvcWithAnActiveSigningKey() {
            // given
            CvcCertificateEntity cvc = createCvcWithSigningKey();

            // when
            boolean acceptable = CertificateEligibilityUtil.isCertificateScepCaCertAcceptable(cvc, false);

            // then
            assertThat(acceptable).isFalse();
        }

        @Test
        void refusesTheCertificateAsCmpSigningCertificate_whenItIsACvcWithAnActiveSigningKey() {
            // given
            CvcCertificateEntity cvc = createCvcWithSigningKey();

            // when
            boolean acceptable = CertificateEligibilityUtil.isCertificateCmpAcceptable(cvc);

            // then
            assertThat(acceptable).isFalse();
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static CvcCertificateEntity createCvcWithSigningKey() {
            CryptographicKey key = aCryptographicKey().build();
            CryptographicKeyItem privateKey = aKeyItem()
                    .withType(KeyType.PRIVATE_KEY)
                    .withState(KeyState.ACTIVE)
                    .build();
            privateKey.setKeyAlgorithm(KeyAlgorithm.ECDSA);
            privateKey.setUsage(List.of(KeyUsage.SIGN));
            privateKey.setKey(key);
            CryptographicKeyItem publicKey = aKeyItem().withType(KeyType.PUBLIC_KEY).withState(KeyState.ACTIVE).build();
            publicKey.setKeyAlgorithm(KeyAlgorithm.ECDSA);
            publicKey.setUsage(List.of(KeyUsage.VERIFY));
            publicKey.setKey(key);
            key.setItems(Set.of(privateKey, publicKey));
            CvcCertificateEntity cvc = new CvcCertificateEntity();
            cvc.setState(CertificateState.ISSUED);
            cvc.setValidationStatus(CertificateValidationStatus.VALID);
            cvc.setKey(key);
            return cvc;
        }
    }
}

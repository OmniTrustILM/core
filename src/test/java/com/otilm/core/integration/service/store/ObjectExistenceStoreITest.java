package com.otilm.core.integration.service.store;

import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.ComplianceProfile;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRequestRepository;
import com.otilm.core.dao.repository.ComplianceProfileRepository;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.dao.repository.CryptographicKeyRepository;
import com.otilm.core.service.store.ObjectExistenceStore;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CommentableHostObjects;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CertificateRequestEntityBuilder.aCertificateRequest;
import static com.otilm.core.util.builders.CryptographicKeyItemBuilder.aKeyItem;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ObjectExistenceStoreITest extends BaseSpringBootTest {

    @Autowired
    private ObjectExistenceStore existenceStore;

    @Autowired
    private ComplianceProfileRepository complianceProfileRepository;

    @Autowired
    private CertificateRepository certificateRepository;

    @Autowired
    private CertificateRequestRepository certificateRequestRepository;

    @Autowired
    private CryptographicKeyRepository keyRepository;

    @Autowired
    private CryptographicKeyItemRepository keyItemRepository;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Autowired
    private ApplicationContext applicationContext;

    private TransactionTemplate transactionTemplate;

    private CommentableHostObjects hostObjects;

    @BeforeEach
    void createTransactionTemplateAndHostObjects() {
        transactionTemplate = new TransactionTemplate(transactionManager);
        hostObjects = new CommentableHostObjects(applicationContext);
    }

    @ParameterizedTest
    @MethodSource("storedHostResources")
    void findsTheObject_whenCoreStoresAnObjectOfTheHostResource(Resource hostResource) {
        // given
        UUID storedObjectUuid = storeObjectOf(hostResource);

        // when
        boolean exists = exists(hostResource, storedObjectUuid);

        // then
        assertThat(exists).isTrue();
    }

    @Test
    void missesTheObject_whenItIsDeleted() {
        // given
        ComplianceProfile host = newHost();
        complianceProfileRepository.delete(host);

        // when
        boolean exists = exists(Resource.COMPLIANCE_PROFILE, host.getUuid());

        // then
        assertThat(exists).isFalse();
    }

    @Test
    void findsTheCertificateRequest_whenACertificateRefersToIt() {
        // given
        CertificateRequestEntity referencedRequest = newCertificateRequest();
        certificateRepository
                .saveAndFlush(aCertificate()
                        .withSerialNumber(UUID.randomUUID().toString())
                        .withFingerprint(UUID.randomUUID().toString())
                        .withCertificateRequest(referencedRequest)
                        .withCertificateRequestUuid(referencedRequest.getUuid())
                        .build());

        // when
        boolean exists = exists(Resource.CERTIFICATE_REQUEST, referencedRequest.getUuid());

        // then
        assertThat(exists).isTrue();
    }

    @Test
    void missesTheCertificateRequest_whenNoCertificateRefersToIt() {
        // given
        CertificateRequestEntity unreferencedRequest = newCertificateRequest();

        // when
        boolean exists = exists(Resource.CERTIFICATE_REQUEST, unreferencedRequest.getUuid());

        // then
        assertThat(exists).isFalse();
    }

    @ParameterizedTest
    @MethodSource("hostResources")
    void missesTheObject_whenNoObjectOfTheHostResourceHasTheUuid(Resource hostResource) {
        // given
        UUID unknownObjectUuid = UUID.randomUUID();

        // when
        boolean exists = exists(hostResource, unknownObjectUuid);

        // then
        assertThat(exists).isFalse();
    }

    @ParameterizedTest
    @EnumSource(names = {"USER", "ROLE"})
    void refusesToLookUp_whenTheAuthServiceStoresTheResource(Resource resource) {
        // given
        UUID objectUuid = UUID.randomUUID();

        // when
        ThrowingCallable lookUp = () -> exists(resource, objectUuid);

        // then
        assertThatThrownBy(lookUp).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void refusesToRun_whenNoTransactionIsActive() {
        // given — no transaction is active

        // when
        ThrowingCallable lookUpWithoutTransaction = () -> existenceStore
                .exists(Resource.COMPLIANCE_PROFILE, UUID.randomUUID());

        // then
        assertThatThrownBy(lookUpWithoutTransaction).isInstanceOf(IllegalTransactionStateException.class);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Resource> hostResources() {
        return Arrays
                .stream(Resource.values())
                .filter(resource -> resource.commentable() || resource.hasComplianceProfiles()
                        || resource.complianceSubject() || resource == Resource.CRYPTOGRAPHIC_KEY_ITEM);
    }

    /** The host resources whose objects Core stores itself; a certificate request counts only through a certificate. */
    private static Stream<Resource> storedHostResources() {
        return hostResources().filter(resource -> resource != Resource.CERTIFICATE_REQUEST);
    }

    /**
     * {@link CommentableHostObjects} covers every commentable resource; a key item, which hosts no comments, joins a
     * key.
     */
    private UUID storeObjectOf(Resource resource) {
        if (resource != Resource.CRYPTOGRAPHIC_KEY_ITEM) {
            return hostObjects.create(resource);
        }
        CryptographicKey key = keyRepository.findById(hostObjects.create(Resource.CRYPTOGRAPHIC_KEY)).orElseThrow();
        CryptographicKeyItem keyItem = aKeyItem().withName("tst-key-item").withType(KeyType.PRIVATE_KEY).build();
        keyItem.setKey(key);
        return keyItemRepository.save(keyItem).getUuid();
    }

    private boolean exists(Resource resource, UUID objectUuid) {
        return Boolean.TRUE.equals(transactionTemplate.execute(status -> existenceStore.exists(resource, objectUuid)));
    }

    private ComplianceProfile newHost() {
        ComplianceProfile host = new ComplianceProfile();
        host.setName("tst-host-" + UUID.randomUUID());
        return complianceProfileRepository.saveAndFlush(host);
    }

    private CertificateRequestEntity newCertificateRequest() {
        String content = Base64
                .getEncoder()
                .encodeToString(UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8));
        return certificateRequestRepository.saveAndFlush(aCertificateRequest().withContent(content).build());
    }
}

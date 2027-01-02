package com.otilm.core.service.writer;

import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.core.cryptography.key.KeyEvent;
import com.otilm.api.model.core.cryptography.key.KeyEventStatus;
import com.otilm.core.dao.entity.CryptographicKeyEventHistory;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.repository.CryptographicKeyEventHistoryRepository;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.dao.repository.CryptographicKeyRepository;
import com.otilm.core.model.crypto.KeyRegistrationSource;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.builders.CryptographicKeyItemBuilder.aKeyItem;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CertificateKeyWriterTest {

    private static final int UNSIZED = -1;

    @Mock
    private CryptographicKeyRepository keyRepository;
    @Mock
    private CryptographicKeyItemRepository itemRepository;
    @Mock
    private CryptographicKeyEventHistoryRepository eventHistoryRepository;
    @InjectMocks
    private CertificateKeyWriter writer;

    @Test
    void describesTheKeyByItsParameterSet_whenTheCertificateKeyIsMlKem() throws Exception {
        // given
        when(itemRepository.insertWithFingerprintConflictResolve(any())).thenReturn(1);
        var mlKem768 = mlKemPublicKey();

        // when
        writer
                .uploadCertificatePublicKey("ml-kem", mlKem768, UNSIZED, "fingerprint",
                        KeyRegistrationSource.certificate("example.com"));

        // then
        CryptographicKeyItem inserted = insertedItem();
        assertThat(inserted.getKeyAlgorithm()).isEqualTo(KeyAlgorithm.MLKEM);
        assertThat(inserted.getParameterSet()).isEqualTo("ML-KEM-768");
        assertThat(inserted.getLength()).isEqualTo(9472);
    }

    @Test
    void classifiesTheKeyAsRsa_whenTheCertificateKeyIsRsaPss() throws Exception {
        // given
        when(itemRepository.insertWithFingerprintConflictResolve(any())).thenReturn(1);
        var rsaPss = rsaPssPublicKey();

        // when
        writer
                .uploadCertificatePublicKey("rsa-pss", rsaPss, 2048, "fingerprint",
                        KeyRegistrationSource.certificate("example.com"));

        // then
        CryptographicKeyItem inserted = insertedItem();
        assertThat(inserted.getKeyAlgorithm()).isEqualTo(KeyAlgorithm.RSA);
        assertThat(inserted.getLength()).isEqualTo(2048);
    }

    @ParameterizedTest
    @MethodSource("sourcesAndTheirMessages")
    void recordsTheCreationNamingTheSource_whenTheKeyIsInserted(KeyRegistrationSource source, String expectedMessage)
            throws Exception {
        // given
        when(itemRepository.insertWithFingerprintConflictResolve(any())).thenReturn(1);
        var publicKey = rsaPssPublicKey();

        // when
        writer.uploadCertificatePublicKey("key", publicKey, 2048, "fingerprint", source);

        // then
        CryptographicKeyEventHistory entry = captureRecordedEntry();
        assertThat(entry.getKeyUuid()).isEqualTo(insertedItem().getUuid());
        assertThat(entry.getEvent()).isEqualTo(KeyEvent.CREATE);
        assertThat(entry.getStatus()).isEqualTo(KeyEventStatus.SUCCESS);
        assertThat(entry.getMessage()).isEqualTo(expectedMessage);
        assertThat(entry.getAdditionalInformation())
                .as("absent metadata, as the other key events store it")
                .isEqualTo("null");
    }

    @Test
    void recordsNothing_whenTheKeyIsAlreadyHeld() throws Exception {
        // given
        var held = aKeyItem().build();
        held.setKeyUuid(UUID.randomUUID());
        when(itemRepository.insertWithFingerprintConflictResolve(any())).thenReturn(0);
        when(itemRepository.findByFingerprint("fingerprint")).thenReturn(Optional.of(held));
        var publicKey = rsaPssPublicKey();

        // when
        UUID keyUuid = writer
                .uploadCertificatePublicKey("key", publicKey, 2048, "fingerprint",
                        KeyRegistrationSource.certificate("example.com"));

        // then
        assertThat(keyUuid).isEqualTo(held.getKeyUuid());
        verifyNoInteractions(eventHistoryRepository);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private CryptographicKeyItem insertedItem() {
        var inserted = ArgumentCaptor.forClass(CryptographicKeyItem.class);
        verify(itemRepository).insertWithFingerprintConflictResolve(inserted.capture());
        return inserted.getValue();
    }

    private CryptographicKeyEventHistory captureRecordedEntry() {
        var recorded = ArgumentCaptor.forClass(CryptographicKeyEventHistory.class);
        verify(eventHistoryRepository).save(recorded.capture());
        return recorded.getValue();
    }

    private static Stream<Arguments> sourcesAndTheirMessages() {
        return Stream
                .of(arguments(KeyRegistrationSource.certificate("example.com"),
                        "Key Registered from Certificate example.com"),
                        arguments(KeyRegistrationSource.certificateRequest("example.com"),
                                "Key Registered from Certificate Request example.com"),
                        arguments(KeyRegistrationSource.discovery("nightly scan"),
                                "Key Discovered by Discovery nightly scan"));
    }

    private static PublicKey mlKemPublicKey() throws Exception {
        var generator = KeyPairGenerator.getInstance("ML-KEM", new BouncyCastleProvider());
        generator.initialize(MLKEMParameterSpec.ml_kem_768);
        return generator.generateKeyPair().getPublic();
    }

    private static PublicKey rsaPssPublicKey() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSASSA-PSS", new BouncyCastleProvider());
        generator.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4));
        return generator.generateKeyPair().getPublic();
    }
}

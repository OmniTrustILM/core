package com.otilm.core.service.handler;

import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.model.crypto.KeyRegistrationSource;
import com.otilm.core.service.CryptographicKeyInternalService;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CertificateHandlerDiscoveredKeyUploadTest {

    @Mock
    private CertificateRepository certificateRepository;
    @Mock
    private X509CertificateRepository x509CertificateRepository;

    @Mock
    private CryptographicKeyInternalService cryptographicKeyService;

    private CertificateHandler handler;
    private PublicKey publicKey;

    @BeforeEach
    void createHandlerAndKey() throws Exception {
        handler = new CertificateHandler();
        handler.setCertificateRepository(certificateRepository);
        handler.setX509CertificateRepository(x509CertificateRepository);
        handler.setCryptographicKeyInternalService(cryptographicKeyService);

        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        publicKey = generator.generateKeyPair().getPublic();
    }

    // ── UploadDiscoveredCertificateKey ───────────────────────────────────────

    @Nested
    class UploadDiscoveredCertificateKey {

        @Test
        void reportsNotAssociated_whenNoCertificateIsCommitted() throws Exception {
            // given
            List<UUID> uuids = List.of(UUID.randomUUID());
            when(certificateRepository.findFirstByUuidIn(uuids)).thenReturn(null);

            // when
            boolean associated = handler.uploadDiscoveredCertificateKey(publicKey, uuids);

            // then
            assertThat(associated).isFalse();
            verify(cryptographicKeyService, never())
                    .uploadCertificatePublicKey(anyString(), any(), anyInt(), anyString(), any());
            verify(certificateRepository, never()).setKeyUuid(any(), anyList());
        }

        @Test
        void skipsTheExistingKeyLookup_whenNoCertificateIsCommitted() throws Exception {
            // given
            List<UUID> uuids = List.of(UUID.randomUUID());
            when(certificateRepository.findFirstByUuidIn(uuids)).thenReturn(null);

            // when
            boolean associated = handler.uploadDiscoveredCertificateKey(publicKey, uuids);

            // then
            // The committed-certificate check must short-circuit before the existing-key lookup, so a pre-existing
            // shared key cannot make a skipped association look clean.
            assertThat(associated).isFalse();
            verify(cryptographicKeyService, never()).findKeyByFingerprint(anyString());
            verify(cryptographicKeyService, never())
                    .uploadCertificatePublicKey(anyString(), any(), anyInt(), anyString(), any());
            verify(certificateRepository, never()).setKeyUuid(any(), anyList());
        }

        @Test
        void uploadsAndAssociatesTheKey_whenTheCertificateIsCommitted() throws Exception {
            // given
            var commonName = "example.com";
            List<UUID> uuids = List.of(UUID.randomUUID());
            UUID keyUuid = UUID.randomUUID();
            X509CertificateEntity certificate = aCertificate().withCommonName(commonName).build();
            when(certificateRepository.findFirstByUuidIn(uuids)).thenReturn(certificate);
            when(cryptographicKeyService.findKeyByFingerprint(anyString())).thenReturn(null);
            when(cryptographicKeyService
                    .uploadCertificatePublicKey(eq("certKey_" + commonName), any(), anyInt(), anyString(),
                            eq(KeyRegistrationSource.certificate(commonName))))
                    .thenReturn(keyUuid);

            // when
            boolean associated = handler.uploadDiscoveredCertificateKey(publicKey, uuids);

            // then
            assertThat(associated).isTrue();
            verify(certificateRepository).setKeyUuid(keyUuid, uuids);
        }

        @Test
        void associatesTheExistingKey_whenTheInventoryAlreadyHoldsIt() throws Exception {
            // given
            List<UUID> uuids = List.of(UUID.randomUUID());
            UUID keyUuid = UUID.randomUUID();
            X509CertificateEntity certificate = aCertificate().withCommonName("example.com").build();
            when(certificateRepository.findFirstByUuidIn(uuids)).thenReturn(certificate);
            when(cryptographicKeyService.findKeyByFingerprint(anyString())).thenReturn(keyUuid);

            // when
            boolean associated = handler.uploadDiscoveredCertificateKey(publicKey, uuids);

            // then
            assertThat(associated).isTrue();
            verify(cryptographicKeyService, never())
                    .uploadCertificatePublicKey(anyString(), any(), anyInt(), anyString(), any());
            verify(certificateRepository).setKeyUuid(keyUuid, uuids);
        }

        @Test
        void namesTheKeyBySerialNumber_whenTheCertificateHasNoCommonName() throws Exception {
            // given
            var fallbackSerialNumber = "AB12CD";
            List<UUID> uuids = List.of(UUID.randomUUID());
            UUID keyUuid = UUID.randomUUID();
            X509CertificateEntity certificate = aCertificate().build();
            certificate.setCommonName(null);
            certificate.setSerialNumber(fallbackSerialNumber);
            when(certificateRepository.findFirstByUuidIn(uuids)).thenReturn(certificate);
            when(cryptographicKeyService.findKeyByFingerprint(anyString())).thenReturn(null);
            when(cryptographicKeyService
                    .uploadCertificatePublicKey(eq("certKey_" + fallbackSerialNumber), any(), anyInt(), anyString(),
                            eq(KeyRegistrationSource.certificate(fallbackSerialNumber))))
                    .thenReturn(keyUuid);

            // when
            boolean associated = handler.uploadDiscoveredCertificateKey(publicKey, uuids);

            // then
            assertThat(associated).isTrue();
            verify(certificateRepository).setKeyUuid(keyUuid, uuids);
        }
    }

    // ── UploadDiscoveredCertificateAltKey ────────────────────────────────────

    @Nested
    class UploadDiscoveredCertificateAltKey {

        @Test
        void reportsNotAssociated_whenNoCertificateIsCommitted() throws Exception {
            // given
            List<UUID> uuids = List.of(UUID.randomUUID());
            when(certificateRepository.findFirstByUuidIn(uuids)).thenReturn(null);

            // when
            boolean associated = handler.uploadDiscoveredCertificateAltKey(publicKey, uuids);

            // then
            assertThat(associated).isFalse();
            verify(cryptographicKeyService, never())
                    .uploadCertificatePublicKey(anyString(), any(), anyInt(), anyString(), any());
            verify(x509CertificateRepository, never()).setAltKeyUuidAndHybridCertificate(any(), anyList());
        }

        @Test
        void uploadsAndAssociatesTheKey_whenTheCertificateIsCommitted() throws Exception {
            // given
            var commonName = "example.com";
            List<UUID> uuids = List.of(UUID.randomUUID());
            UUID keyUuid = UUID.randomUUID();
            X509CertificateEntity certificate = aCertificate().withCommonName(commonName).build();
            when(certificateRepository.findFirstByUuidIn(uuids)).thenReturn(certificate);
            when(cryptographicKeyService.findKeyByFingerprint(anyString())).thenReturn(null);
            when(cryptographicKeyService
                    .uploadCertificatePublicKey(eq("altCertKey_" + commonName), any(), anyInt(), anyString(),
                            eq(KeyRegistrationSource.certificate(commonName))))
                    .thenReturn(keyUuid);

            // when
            boolean associated = handler.uploadDiscoveredCertificateAltKey(publicKey, uuids);

            // then
            assertThat(associated).isTrue();
            verify(x509CertificateRepository).setAltKeyUuidAndHybridCertificate(keyUuid, uuids);
        }
    }
}

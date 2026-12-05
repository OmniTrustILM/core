package com.otilm.core.service.trust;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.TrustedCertificateRepository;
import com.otilm.core.events.handlers.discovery.DiscoveredCertificateImport;
import com.otilm.core.helpers.CertificateGeneratorHelper;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.writer.TrustedCertificateWriter;
import java.security.cert.X509Certificate;
import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TrustedCertificateImporterTest {

    @Mock
    private TrustedCertificateRepository trustedCertificateRepository;
    @Mock
    private TrustedCertificateWriter writer;
    @Mock
    private CertificateInternalService certificateInternalService;
    @Mock
    private TrustedCertificateAuditor auditor;

    @InjectMocks
    private TrustedCertificateImporter importer;

    @Test
    void recordsTheImportWithItsOwnTransaction_whenItImportsACertificate() throws Exception {
        // given — the record goes with the import's transaction, so a later failure of the comparison cannot lose it
        X509Certificate onThePlatform = CertificateGeneratorHelper
                .generateCACertificate(null, "CN=Platform CA " + UUID.randomUUID());
        X509CertificateEntity inventory = aCertificate().withUuid(UUID.randomUUID()).build();
        when(certificateInternalService.createDiscoveredCertificateAtomic(any()))
                .thenReturn(new DiscoveredCertificateImport(inventory));
        when(trustedCertificateRepository.findByCertificateUuidForUpdate(inventory.getUuid()))
                .thenReturn(Optional.empty());
        TrustedCertificate inserted = new TrustedCertificate();
        inserted.setUuid(UUID.randomUUID());
        when(writer.insert(any(), eq(false), eq(true), eq(TrustedCertificatePlatformState.APPLIED)))
                .thenReturn(inserted);
        PlatformRecord platformRecord = new PlatformRecord("p1", null, onThePlatform.getEncoded(),
                TrustedCertificatePlatformState.APPLIED, null);

        // when
        importer.importRecord(platformRecord, OffsetDateTime.now());

        // then
        verify(auditor).recordImportAfterCommit(eq(Operation.CREATE), eq(inserted.getUuid()), anyString());
    }

    @Test
    void throws_whenTheInventoryCannotStoreTheCertificate() throws Exception {
        // given — the certificate's content row was gone when discovery read it back
        X509Certificate onThePlatform = CertificateGeneratorHelper
                .generateCACertificate(null, "CN=Platform CA " + UUID.randomUUID());
        when(certificateInternalService.createDiscoveredCertificateAtomic(any()))
                .thenThrow(new NotFoundException("Certificate content", "1"));
        PlatformRecord platformRecord = new PlatformRecord("p1", null, onThePlatform.getEncoded(),
                TrustedCertificatePlatformState.APPLIED, null);

        // when
        ThrowingCallable importing = () -> importer.importRecord(platformRecord, OffsetDateTime.now());

        // then
        assertThatThrownBy(importing).isInstanceOf(IllegalStateException.class);
        verifyNoInteractions(writer, auditor);
    }
}

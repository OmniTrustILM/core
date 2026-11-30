package com.otilm.core.container;

import com.otilm.api.model.client.inspection.InspectedEntryDto;
import com.otilm.api.model.client.inspection.InspectedEntryKind;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.CvcCertificateTypeHandler;
import com.otilm.core.certificate.type.X509CertificateTypeHandler;
import com.otilm.core.key.normalization.KeyNormalizer;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static com.otilm.core.certificate.type.cvc.CvcFixtures.read;
import static org.assertj.core.api.Assertions.assertThat;

class ContainerReaderCvcTest {

    private final ContainerReader reader = new ContainerReader(List.of(new PemFormat(), new DerFormat()),
            new ContainerAssembler(new KeyNormalizer()), new TypedEntryReader(new CertificateTypeHandlerRegistry(
                    List.of(new X509CertificateTypeHandler(), new CvcCertificateTypeHandler()))));

    @BeforeAll
    static void registerProviders() {
        ContainerFixtures.registerProviders();
    }

    @Test
    void describesTheCvcaByItsReferences_whenTheFileIsACvcCertificate() {
        // given
        byte[] cvca = read("cvca.cvc-der");

        // when
        InspectedEntryDto inspected = inspect(cvca);

        // then
        assertThat(inspected.getKind()).isEqualTo(InspectedEntryKind.CERTIFICATE);
        assertThat(inspected.getCertificateType()).isEqualTo(CertificateType.CVC);
        assertThat(inspected.getHolder()).isEqualTo("SEILMCVCA00001");
        assertThat(inspected.getIssuerReference()).isEqualTo("SEILMCVCA00001");
        assertThat(inspected.getSubjectDn()).isNull();
        assertThat(inspected.getIssuerDn()).isNull();
        assertThat(inspected.getFingerprint()).isNotBlank();
        assertThat(inspected.getKeyAlgorithm()).isNotNull();
    }

    @Test
    void reportsTheIssuerReferenceOfTheDv_whenTheFileIsATerminalCertificate() {
        // given
        byte[] terminal = read("terminal-00001.cvc-der");

        // when
        InspectedEntryDto inspected = inspect(terminal);

        // then
        assertThat(inspected.getHolder()).isEqualTo("SEILMTERM00001");
        assertThat(inspected.getIssuerReference()).isEqualTo("SEILMDV00001");
    }

    @Test
    void reportsTheLastDayAsTheStartOfTheNextDay_whenTheCertificateIsCvc() {
        // given
        byte[] terminal = read("terminal-00001.cvc-der");

        // when
        InspectedEntryDto inspected = inspect(terminal);

        // then
        OffsetDateTime notAfter = inspected.getNotAfter();
        assertThat(notAfter.getOffset()).isEqualTo(ZoneOffset.UTC);
        assertThat(notAfter.toLocalTime()).isEqualTo(LocalTime.MIDNIGHT);
        assertThat(inspected.getNotBefore()).isBefore(notAfter);
    }

    @Test
    void describesTheRequestByItsHolder_whenTheFileIsACvcRequest() {
        // given
        byte[] request = read("request-00001.cvreq");

        // when
        InspectedEntryDto inspected = inspect(request);

        // then
        assertThat(inspected.getKind()).isEqualTo(InspectedEntryKind.SIGNING_REQUEST);
        assertThat(inspected.getCertificateType()).isEqualTo(CertificateType.CVC);
        assertThat(inspected.getHolder()).isEqualTo("SEILMTERM00001");
    }

    @Test
    void describesAnAuthenticatedRequestByItsHolder_whenTheFileIsAuthenticated() {
        // given
        byte[] authenticated = read("request-authenticated-00004.cvreq");

        // when
        InspectedEntryDto inspected = inspect(authenticated);

        // then
        assertThat(inspected.getHolder()).isEqualTo("SEILMTERM00004");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private InspectedEntryDto inspect(byte[] file) {
        Container container = reader.read(file, null);
        assertThat(container.entries()).hasSize(1);
        return InspectedEntryMapper.map(container.entries().getFirst());
    }
}

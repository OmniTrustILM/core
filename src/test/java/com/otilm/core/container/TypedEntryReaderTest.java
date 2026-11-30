package com.otilm.core.container;

import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.certificate.type.ParsedRequest;
import com.otilm.core.certificate.type.stub.StubCertificateTypeHandler;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.container.ContainerFixtures.sha256;
import static com.otilm.core.util.StubCertificateFixtures.certificate;
import static com.otilm.core.util.StubCertificateFixtures.request;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TypedEntryReaderTest {

    private static final String SSH_CODE = CertificateType.SSH.getCode();

    @Mock
    private CertificateTypeHandler handler;

    private final TypedEntryReader reader = new TypedEntryReader(
            new CertificateTypeHandlerRegistry(List.of(new StubCertificateTypeHandler())));

    @Test
    void readsTheFileAsACertificate_whenAHandlerOfAnotherTypeTakesItAsOne() {
        // given
        byte[] certificateOfAnotherType = certificate("42", "holder-one");

        // when
        Optional<ContainerEntry> entry = reader.read(certificateOfAnotherType);

        // then
        assertThat(entry).get().isInstanceOfSatisfying(TypedCertificateEntry.class, certificate -> {
            assertThat(certificate.reference()).isEqualTo(sha256(certificateOfAnotherType));
            assertThat(certificate.certificate().properties().identifier()).isEqualTo("42");
        });
    }

    @Test
    void readsTheFileAsARequest_whenAHandlerOfAnotherTypeTakesItAsOne() {
        // given
        byte[] requestOfAnotherType = request("holder-one", true, "");

        // when
        Optional<ContainerEntry> entry = reader.read(requestOfAnotherType);

        // then
        assertThat(entry).get().isInstanceOfSatisfying(TypedRequestEntry.class, request -> {
            assertThat(request.reference()).isEqualTo(sha256(requestOfAnotherType));
            assertThat(request.request().holder()).isEqualTo("holder-one");
        });
    }

    @Test
    void readsNothing_whenNoHandlerTakesTheFile() {
        // given
        byte[] unknownContent = "neither a certificate nor a request".getBytes(StandardCharsets.UTF_8);

        // when
        Optional<ContainerEntry> entry = reader.read(unknownContent);

        // then
        assertThat(entry).isEmpty();
    }

    @Test
    void namesACertificateByTheEncodingTheHandlerRead_whenItDiffersFromTheFile() {
        // given
        byte[] file = {1, 2, 3};
        byte[] encodingTheHandlerRead = {4, 5, 6};
        var readerOfAnotherType = createReaderAsking(SSH_CODE);
        when(handler.parseCertificate(file))
                .thenReturn(Optional.of(new ParsedCertificate(SSH_CODE, encodingTheHandlerRead, null)));

        // when
        Optional<ContainerEntry> entry = readerOfAnotherType.read(file);

        // then
        assertThat(entry).get().extracting(ContainerEntry::reference).isEqualTo(sha256(encodingTheHandlerRead));
    }

    @Test
    void namesARequestByTheEncodingTheHandlerRead_whenItDiffersFromTheFile() {
        // given
        byte[] file = {1, 2, 3};
        byte[] encodingTheHandlerRead = {4, 5, 6};
        var readerOfAnotherType = createReaderAsking(SSH_CODE);
        when(handler.parseCertificate(file)).thenReturn(Optional.empty());
        when(handler.parseRequest(file))
                .thenReturn(Optional
                        .of(new ParsedRequest(SSH_CODE, CertificateRequestFormat.PKCS10, encodingTheHandlerRead,
                                "holder-one", null)));

        // when
        Optional<ContainerEntry> entry = readerOfAnotherType.read(file);

        // then
        assertThat(entry).get().extracting(ContainerEntry::reference).isEqualTo(sha256(encodingTheHandlerRead));
    }

    @Test
    void leavesTheX509HandlerUnasked_whenReadingAFile() {
        // given
        var readerWithX509Only = createReaderAsking(CertificateType.X509.getCode());

        // when
        Optional<ContainerEntry> entry = readerWithX509Only.read(new byte[]{0x30, 0x00});

        // then
        assertThat(entry).isEmpty();
        verify(handler, never()).parseCertificate(any());
        verify(handler, never()).parseRequest(any());
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private TypedEntryReader createReaderAsking(String typeCodeOfTheHandler) {
        when(handler.typeCode()).thenReturn(typeCodeOfTheHandler);
        return new TypedEntryReader(new CertificateTypeHandlerRegistry(List.of(handler)));
    }
}

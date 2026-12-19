package com.otilm.core.container;

import com.otilm.api.exception.ValidationException;
import com.otilm.core.certificate.type.CertificateTypeHandlerException;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.stub.StubCertificateTypeHandler;
import com.otilm.core.key.normalization.KeyNormalizer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.cert.X509CertificateHolder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static com.otilm.core.container.ContainerFixtures.sha256;
import static com.otilm.core.util.StubCertificateFixtures.certificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ContainerReaderTypedEntryTest {

    private final ContainerReader reader = new ContainerReader(List.of(new PemFormat(), new DerFormat()),
            new ContainerAssembler(new KeyNormalizer()),
            new TypedEntryReader(new CertificateTypeHandlerRegistry(List.of(new StubCertificateTypeHandler()))));

    @BeforeAll
    static void registerProviders() {
        ContainerFixtures.registerProviders();
    }

    @Test
    void readsTheFileAsItsOneEntry_whenTheFormatsRefuseItAndAHandlerOfAnotherTypeTakesIt() {
        // given
        byte[] certificateOfAnotherType = certificate("42", "holder-one");

        // when
        Container container = reader.read(certificateOfAnotherType, null);

        // then
        assertThat(container.digest()).isEqualTo(sha256(certificateOfAnotherType));
        assertThat(container.entries()).singleElement().isInstanceOf(TypedCertificateEntry.class);
    }

    @Test
    void keepsTheRefusalOfTheFormats_whenNoHandlerTakesTheFile() {
        // given
        byte[] unknownContent = "neither a certificate nor a request".getBytes(StandardCharsets.UTF_8);

        // when
        ThrowingCallable read = () -> reader.read(unknownContent, null);

        // then
        assertThatThrownBy(read)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining(ContainerRefusal.NOT_SUPPORTED_FORMAT);
    }

    @Test
    void refusesWithTheWordsOfTheHandler_whenItRecognizesTheFileAndFindsItMalformed() {
        // given
        byte[] malformedCertificateOfAnotherType = "STUB-CERT|too|few|fields".getBytes(StandardCharsets.UTF_8);

        // when
        ThrowingCallable read = () -> reader.read(malformedCertificateOfAnotherType, null);

        // then
        assertThatThrownBy(read)
                .isInstanceOf(CertificateTypeHandlerException.class)
                .hasMessageContaining("A stub certificate has six fields");
    }

    @Test
    void readsAnX509CertificateThroughTheFormats_whenAHandlerOfAnotherTypeIsRegistered() throws Exception {
        // given
        X509CertificateHolder x509Certificate = ContainerFixtures.selfSigned(ContainerFixtures.ec(), "CN=Leaf");

        // when
        Container container = reader.read(x509Certificate.getEncoded(), null);

        // then
        assertThat(container.entries()).singleElement().isInstanceOf(CertificateEntry.class);
    }
}

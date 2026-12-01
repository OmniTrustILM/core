package com.otilm.core.service.handler.authority;

import com.otilm.api.exception.CertificateRequestException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.core.certificate.type.CvcCertificateTypeHandler;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.service.CertificateInternalService;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.CvcFixtures.read;
import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthorityIssuerChainTest {

    @Mock
    private AuthorityProviderAdapterFactory adapterFactory;
    @Mock
    private AuthorityProviderAdapter adapter;
    @Mock
    private CertificateRepository certificateRepository;
    @Mock
    private CertificateInternalService certificateService;

    private final CvcCertificateTypeHandler handler = new CvcCertificateTypeHandler();
    private AuthorityIssuerChain chain;
    private RaProfile raProfile;
    private AuthorityInstanceReference authority;

    @BeforeEach
    void createTheChainReader() {
        chain = new AuthorityIssuerChain(adapterFactory, certificateRepository, certificateService);
        authority = new AuthorityInstanceReference();
        raProfile = new RaProfile();
        raProfile.setName("cvc-profile");
        raProfile.setAuthorityInstanceReference(authority);
    }

    @Test
    void readsTheChainInTheOrderTheAuthorityGivesIt_whenTheHandlerReadsEveryCertificate() throws Exception {
        // given
        when(adapterFactory.forAuthority(authority)).thenReturn(adapter);
        when(adapter.getCaCertificates(authority, raProfile))
                .thenReturn(List.of(createChainEntry("dv.cvc-der"), createChainEntry("cvca.cvc-der")));

        // when
        List<ParsedCertificate> read = chain.read(raProfile, handler);

        // then
        assertThat(read).extracting(c -> c.properties().identifier()).containsExactly("SEILMDV00001", "SEILMCVCA00001");
    }

    @Test
    void readsNothing_whenTheAuthorityCannotBeAsked() throws Exception {
        // given
        when(adapterFactory.forAuthority(authority)).thenReturn(adapter);
        when(adapter.getCaCertificates(authority, raProfile)).thenThrow(new ConnectorException("unreachable"));

        // when
        List<ParsedCertificate> read = chain.read(raProfile, handler);

        // then
        assertThat(read).isEmpty();
    }

    @Test
    void readsNothing_whenAnEntryIsNotACertificateOfTheType() throws Exception {
        // given
        byte[] notCvc = {0x30, 0x03, 0x02, 0x01, 0x01};
        when(adapterFactory.forAuthority(authority)).thenReturn(adapter);
        when(adapter.getCaCertificates(authority, raProfile))
                .thenReturn(List
                        .of(createChainEntry("dv.cvc-der"), AdapterOperationResult
                                .syncOk(Base64.getEncoder().encodeToString(notCvc), List.of(), null)));

        // when
        List<ParsedCertificate> read = chain.read(raProfile, handler);

        // then
        assertThat(read).isEmpty();
    }

    @Test
    void readsNothing_whenAnEntryHasNoCertificateData() throws Exception {
        // given
        when(adapterFactory.forAuthority(authority)).thenReturn(adapter);
        when(adapter.getCaCertificates(authority, raProfile))
                .thenReturn(List.of(AdapterOperationResult.syncOk(null, List.of(), null)));

        // when
        List<ParsedCertificate> read = chain.read(raProfile, handler);

        // then
        assertThat(read).isEmpty();
    }

    @Test
    void storesOnlyTheCertificatesTheInventoryLacks_whenStoringTheChain() throws Exception {
        // given
        ParsedCertificate known = handler.parseCertificate(read("cvca.cvc-der")).orElseThrow();
        ParsedCertificate unknown = handler.parseCertificate(read("dv.cvc-der")).orElseThrow();
        when(certificateRepository.findByFingerprint(known.properties().fingerprint()))
                .thenReturn(Optional.of(aCertificate().build()));
        when(certificateRepository.findByFingerprint(unknown.properties().fingerprint())).thenReturn(Optional.empty());

        // when
        chain.store(List.of(unknown, known));

        // then
        verify(certificateService)
                .createCertificate(Base64.getEncoder().encodeToString(unknown.encoded()), CertificateType.CVC);
        verify(certificateService, never())
                .createCertificate(Base64.getEncoder().encodeToString(known.encoded()), CertificateType.CVC);
    }

    @Test
    void goesOn_whenACertificateOfTheChainWasStoredMeanwhile() throws Exception {
        // given
        ParsedCertificate first = handler.parseCertificate(read("dv.cvc-der")).orElseThrow();
        ParsedCertificate second = handler.parseCertificate(read("cvca.cvc-der")).orElseThrow();
        when(certificateRepository.findByFingerprint(first.properties().fingerprint()))
                .thenReturn(Optional.empty(), Optional.of(aCertificate().build()));
        when(certificateRepository.findByFingerprint(second.properties().fingerprint())).thenReturn(Optional.empty());
        when(certificateService
                .createCertificate(Base64.getEncoder().encodeToString(first.encoded()), CertificateType.CVC))
                .thenThrow(new IllegalStateException("duplicate key"));

        // when
        chain.store(List.of(first, second));

        // then
        verify(certificateService)
                .createCertificate(Base64.getEncoder().encodeToString(second.encoded()), CertificateType.CVC);
    }

    @Test
    void refusesToGoOn_whenACertificateOfTheChainCannotBeStored() throws Exception {
        // given
        ParsedCertificate first = handler.parseCertificate(read("dv.cvc-der")).orElseThrow();
        ParsedCertificate second = handler.parseCertificate(read("cvca.cvc-der")).orElseThrow();
        when(certificateRepository.findByFingerprint(any())).thenReturn(Optional.empty());
        when(certificateService
                .createCertificate(Base64.getEncoder().encodeToString(first.encoded()), CertificateType.CVC))
                .thenThrow(new IllegalStateException("refused"));

        // when
        ThrowingCallable storing = () -> chain.store(List.of(first, second));

        // then
        assertThatThrownBy(storing)
                .isInstanceOf(CertificateRequestException.class)
                .hasMessageContaining("cannot be stored");
        verify(certificateService, never())
                .createCertificate(Base64.getEncoder().encodeToString(second.encoded()), CertificateType.CVC);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static AdapterOperationResult createChainEntry(String sample) {
        return AdapterOperationResult.syncOk(Base64.getEncoder().encodeToString(read(sample)), List.of(), null);
    }
}

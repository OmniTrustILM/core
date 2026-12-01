package com.otilm.core.signing.rawsigning;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.connector.v2.ConnectorInterface;
import com.otilm.api.model.common.enums.BitMaskEnum;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.core.certificate.CertificateDto;
import com.otilm.api.model.core.cryptography.key.KeyState;
import com.otilm.api.model.core.cryptography.key.KeyUsage;
import com.otilm.core.dao.entity.TokenInstanceReference;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRepository.CertificateKeyLink;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.model.crypto.CryptographicKeyItemOperationRow;
import com.otilm.core.service.handler.DataDigestSigningCapability;
import com.otilm.core.service.handler.DataDigestSigningCapability.Support;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class RawSigningCertificateFilterTest {

    @Mock
    private CertificateRepository certificateRepository;

    @Mock
    private CryptographicKeyItemRepository cryptographicKeyItemRepository;

    @Mock
    private DataDigestSigningCapability dataDigestSigningCapability;

    @InjectMocks
    private RawSigningCertificateFilter filter;

    @Test
    void asksForProviderSupportOncePerToken_whenKeysShareTheToken() throws Exception {
        // given
        var sharedToken = UUID.randomUUID();
        ListedCertificate first = createListedCertificate(KeyAlgorithm.RSA, sharedToken);
        ListedCertificate second = createListedCertificate(KeyAlgorithm.ECDSA, sharedToken);
        stubCertificates(first, second);
        when(dataDigestSigningCapability.of(any())).thenReturn(Support.SUPPORTED);

        // when
        List<CertificateDto> retained = filter.retainDataDigestSigningKeys(List.of(first.dto(), second.dto()));

        // then
        assertThat(retained).containsExactly(first.dto(), second.dto());
        verify(dataDigestSigningCapability, times(1)).of(any());
    }

    @Test
    void retainsBothCertificates_whenRenewalSharesTheKey() throws Exception {
        // given — a renewal keeps the key, so the earlier and the renewed certificate sign with the same item
        ListedCertificate original = createListedCertificate(KeyAlgorithm.RSA, UUID.randomUUID());
        ListedCertificate renewal = createRenewalOf(original);
        stubCertificates(original, renewal);
        when(dataDigestSigningCapability.of(any())).thenReturn(Support.SUPPORTED);

        // when
        List<CertificateDto> retained = filter.retainDataDigestSigningKeys(List.of(original.dto(), renewal.dto()));

        // then
        assertThat(retained).containsExactly(original.dto(), renewal.dto());
    }

    @Test
    void leavesOutCertificate_whenItsKeyAlgorithmCannotSignDigests() {
        // given
        ListedCertificate mlDsa = createListedCertificate(KeyAlgorithm.MLDSA, UUID.randomUUID());
        stubCertificates(mlDsa);

        // when
        List<CertificateDto> retained = filter.retainDataDigestSigningKeys(List.of(mlDsa.dto()));

        // then
        assertThat(retained).isEmpty();
        verifyNoInteractions(dataDigestSigningCapability);
    }

    @Test
    void leavesOutCertificate_whenItsTokenIsGone() throws Exception {
        // given
        ListedCertificate onRemovedToken = createListedCertificate(KeyAlgorithm.RSA, UUID.randomUUID());
        stubCertificates(onRemovedToken);
        var tokenGone = new NotFoundException(TokenInstanceReference.class, onRemovedToken.tokenUuid());
        when(dataDigestSigningCapability.of(any())).thenThrow(tokenGone);

        // when
        List<CertificateDto> retained = filter.retainDataDigestSigningKeys(List.of(onRemovedToken.dto()));

        // then
        assertThat(retained).isEmpty();
    }

    @Test
    void queriesNothing_whenNoCertificateIsListed() {
        // given — no certificate passed the eligibility query
        List<CertificateDto> noCertificates = List.of();

        // when
        List<CertificateDto> retained = filter.retainDataDigestSigningKeys(noCertificates);

        // then
        assertThat(retained).isEmpty();
        verifyNoInteractions(certificateRepository, cryptographicKeyItemRepository, dataDigestSigningCapability);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /** A listed certificate and the private key item of its key, on a v2 token. */
    private record ListedCertificate(CertificateDto dto, UUID keyUuid, UUID tokenUuid,
            CryptographicKeyItemOperationRow privateKeyRow) {
    }

    private static ListedCertificate createListedCertificate(KeyAlgorithm algorithm, UUID tokenUuid) {
        var certificateUuid = UUID.randomUUID();
        var keyUuid = UUID.randomUUID();
        var dto = new CertificateDto();
        dto.setUuid(certificateUuid.toString());
        int sign = BitMaskEnum.convertSetToBitMask(EnumSet.of(KeyUsage.SIGN));
        var privateKeyRow = new CryptographicKeyItemOperationRow(UUID.randomUUID(), true, algorithm, KeyState.ACTIVE,
                KeyType.PRIVATE_KEY, sign, null, UUID.randomUUID(), null, keyUuid, UUID.randomUUID(),
                UUID.randomUUID().toString(), ConnectorInterface.CRYPTOGRAPHY, "v2", tokenUuid, UUID.randomUUID());
        return new ListedCertificate(dto, keyUuid, tokenUuid, privateKeyRow);
    }

    private static ListedCertificate createRenewalOf(ListedCertificate original) {
        var dto = new CertificateDto();
        dto.setUuid(UUID.randomUUID().toString());
        return new ListedCertificate(dto, original.keyUuid(), original.tokenUuid(), original.privateKeyRow());
    }

    private void stubCertificates(ListedCertificate... certificates) {
        List<CertificateKeyLink> links = Arrays
                .stream(certificates)
                .map(RawSigningCertificateFilterTest::toKeyLink)
                .toList();
        List<CryptographicKeyItemOperationRow> rows = Arrays
                .stream(certificates)
                .map(ListedCertificate::privateKeyRow)
                .distinct()
                .toList();
        when(certificateRepository.findKeyLinksByUuidIn(anyCollection())).thenReturn(links);
        when(cryptographicKeyItemRepository.findPrivateOperationRowsByKeyUuidIn(anyCollection())).thenReturn(rows);
    }

    private static CertificateKeyLink toKeyLink(ListedCertificate certificate) {
        UUID certificateUuid = UUID.fromString(certificate.dto().getUuid());
        return new CertificateKeyLink() {

            @Override
            public UUID getUuid() {
                return certificateUuid;
            }

            @Override
            public UUID getKeyUuid() {
                return certificate.keyUuid();
            }
        };
    }
}

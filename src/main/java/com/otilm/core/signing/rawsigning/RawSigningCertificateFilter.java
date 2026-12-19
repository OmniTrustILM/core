package com.otilm.core.signing.rawsigning;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.core.certificate.CertificateDto;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRepository.CertificateKeyLink;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.model.crypto.CryptographicKeyItemOperationModel;
import com.otilm.core.model.crypto.CryptographicKeyItemOperationRow;
import com.otilm.core.model.signing.SigningKeyItems;
import com.otilm.core.service.handler.DataDigestSigningCapability;
import com.otilm.core.service.handler.DataDigestSigningCapability.Support;
import com.otilm.core.signing.engine.signer.PrehashedSigning;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.stereotype.Component;

/**
 * Leaves out the certificates a raw-signing profile save would refuse for the key's algorithm or cryptography provider:
 * the algorithm must be able to sign a data digest, and the provider must sign one as it is. Both rules are applied to
 * the private key item the signer would pick. Save still applies its other rules, such as the key's binding to profiles
 * of other workflows.
 */
@Component
public class RawSigningCertificateFilter {

    private final CertificateRepository certificateRepository;
    private final CryptographicKeyItemRepository cryptographicKeyItemRepository;
    private final DataDigestSigningCapability dataDigestSigningCapability;

    public RawSigningCertificateFilter(CertificateRepository certificateRepository,
            CryptographicKeyItemRepository cryptographicKeyItemRepository,
            DataDigestSigningCapability dataDigestSigningCapability) {
        this.certificateRepository = certificateRepository;
        this.cryptographicKeyItemRepository = cryptographicKeyItemRepository;
        this.dataDigestSigningCapability = dataDigestSigningCapability;
    }

    /**
     * @param certificates certificates that already passed the signing eligibility rules
     * @return those of them whose key passes both rules, in the given order
     */
    public List<CertificateDto> retainDataDigestSigningKeys(List<CertificateDto> certificates) {
        if (certificates.isEmpty()) {
            return certificates;
        }
        List<UUID> certificateUuids = certificates.stream().map(RawSigningCertificateFilter::uuidOf).toList();
        List<CertificateKeyLink> keyLinks = certificateRepository.findKeyLinksByUuidIn(certificateUuids);
        Set<UUID> keyUuids = keyLinks.stream().map(CertificateKeyLink::getKeyUuid).collect(Collectors.toSet());
        Set<UUID> savableKeyUuids = savableKeyUuids(keyUuids);
        Set<UUID> savableCertificateUuids = keyLinks
                .stream()
                .filter(link -> savableKeyUuids.contains(link.getKeyUuid()))
                .map(CertificateKeyLink::getUuid)
                .collect(Collectors.toSet());
        return certificates
                .stream()
                .filter(certificate -> savableCertificateUuids.contains(uuidOf(certificate)))
                .toList();
    }

    /**
     * Whether a provider signs data digests depends only on the token, so the features its registered connector
     * advertises are looked up once per token, through the signing item of any of its keys.
     */
    private Set<UUID> savableKeyUuids(Set<UUID> keyUuids) {
        Map<UUID, List<CryptographicKeyItemOperationModel>> signingItemsByToken = signingItems(keyUuids)
                .stream()
                .filter(item -> PrehashedSigning.admitsKeyAlgorithm(item.keyAlgorithm()))
                .collect(Collectors.groupingBy(CryptographicKeyItemOperationModel::tokenInstanceReferenceUuid));
        return signingItemsByToken
                .values()
                .stream()
                .filter(tokenItems -> signsDataDigests(tokenItems.getFirst()))
                .flatMap(List::stream)
                .map(CryptographicKeyItemOperationModel::keyUuid)
                .collect(Collectors.toSet());
    }

    private List<CryptographicKeyItemOperationModel> signingItems(Set<UUID> keyUuids) {
        Map<UUID, List<CryptographicKeyItemOperationModel>> privateItemsByKey = cryptographicKeyItemRepository
                .findPrivateOperationRowsByKeyUuidIn(keyUuids)
                .stream()
                .filter(RawSigningCertificateFilter::hasConnectorInterface)
                .map(CryptographicKeyItemOperationRow::toModel)
                .collect(Collectors.groupingBy(CryptographicKeyItemOperationModel::keyUuid));
        return privateItemsByKey
                .values()
                .stream()
                .map(privateItems -> SigningKeyItems.first(KeyType.PRIVATE_KEY, privateItems).orElseThrow())
                .toList();
    }

    /**
     * A version 1 provider cannot sign data digests, so its rows are dropped before conversion: such a connector names
     * its tokens as it likes, and conversion would fail on a name that is not a UUID.
     */
    private static boolean hasConnectorInterface(CryptographicKeyItemOperationRow row) {
        return row.connectorInterfaceCode() != null;
    }

    /** A token removed since the certificates were listed can take no profile. */
    private boolean signsDataDigests(CryptographicKeyItemOperationModel signingItem) {
        try {
            return dataDigestSigningCapability.of(signingItem) == Support.SUPPORTED;
        } catch (NotFoundException e) {
            return false;
        }
    }

    private static UUID uuidOf(CertificateDto certificate) {
        return UUID.fromString(certificate.getUuid());
    }
}

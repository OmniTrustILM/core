package com.otilm.core.service.writer;

import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.core.cryptography.key.KeyEvent;
import com.otilm.api.model.core.cryptography.key.KeyEventStatus;
import com.otilm.api.model.core.cryptography.key.KeyState;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyEventHistory;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.repository.CryptographicKeyEventHistoryRepository;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.dao.repository.CryptographicKeyRepository;
import com.otilm.core.key.description.KeyDescriber;
import com.otilm.core.key.description.KeyParameters;
import com.otilm.core.model.crypto.KeyRegistrationSource;
import com.otilm.core.util.CryptographyUtil;
import com.otilm.core.util.MetaDefinitions;
import java.security.PublicKey;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Base64;
import java.util.UUID;

@Writer
public class CertificateKeyWriter {

    private final CryptographicKeyRepository keyRepository;
    private final CryptographicKeyItemRepository itemRepository;
    private final CryptographicKeyEventHistoryRepository eventHistoryRepository;

    public CertificateKeyWriter(CryptographicKeyRepository keyRepository, CryptographicKeyItemRepository itemRepository,
            CryptographicKeyEventHistoryRepository eventHistoryRepository) {
        this.keyRepository = keyRepository;
        this.itemRepository = itemRepository;
        this.eventHistoryRepository = eventHistoryRepository;
    }

    /**
     * Imports a public key Core holds without a token — a certificate's, a certificate request's, or one a discovery
     * found on its own — adopting the existing parent when its fingerprint is already stored. An inserted item gets a
     * creation history entry naming the source; an adopted one keeps its history unchanged. Parent creation, item
     * insertion, its history entry, and unused-parent cleanup commit or roll back together with the caller.
     *
     * @param name name for a newly created parent and public-key item
     * @param publicKey non-null public key to import
     * @param keyLength public-key length in bits, kept for a key of an algorithm outside Core's parameter table
     * @param fingerprint non-null fingerprint identifying the public key
     * @param source where the key came from
     * @return UUID of the parent containing the public-key item
     * @throws IllegalStateException if a conflicting fingerprint no longer identifies an existing item
     */
    public UUID uploadCertificatePublicKey(String name, PublicKey publicKey, int keyLength, String fingerprint,
            KeyRegistrationSource source) {
        CryptographicKey parent = new CryptographicKey();
        parent.setName(name);
        keyRepository.save(parent);
        CryptographicKeyItem item = publicKeyItem(parent, publicKey, keyLength, fingerprint);
        if (itemRepository.insertWithFingerprintConflictResolve(item) == 1) {
            eventHistoryRepository.save(creationEntry(item, source));
            return parent.getUuid();
        }

        UUID survivingKeyUuid = itemRepository
                .findByFingerprint(fingerprint)
                .map(CryptographicKeyItem::getKeyUuid)
                .orElseThrow(() -> new IllegalStateException(
                        "Public key with the same fingerprint was committed concurrently but could no longer be read"));
        keyRepository.delete(parent);
        return survivingKeyUuid;
    }

    private static CryptographicKeyEventHistory creationEntry(CryptographicKeyItem item, KeyRegistrationSource source) {
        CryptographicKeyEventHistory entry = new CryptographicKeyEventHistory();
        // By UUID, not as an entity: the native insert leaves the item unknown to the persistence context.
        entry.setKeyUuid(item.getUuid());
        entry.setEvent(KeyEvent.CREATE);
        entry.setStatus(KeyEventStatus.SUCCESS);
        entry.setMessage(source.historyMessage());
        entry.setAdditionalInformation(MetaDefinitions.serialize(null));
        return entry;
    }

    private CryptographicKeyItem publicKeyItem(CryptographicKey parent, PublicKey publicKey, int keyLength,
            String fingerprint) {
        LocalDateTime now = LocalDateTime.now(ZoneId.systemDefault());
        byte[] encodedKey = publicKey.getEncoded();
        CryptographicKeyItem item = new CryptographicKeyItem();
        item.setUuid(UUID.randomUUID());
        item.setName(parent.getName());
        item.setType(KeyType.PUBLIC_KEY);
        item.setKey(parent);
        item
                .describeAs(KeyDescriber
                        .describe(KeyParameters.ofSpki(encodedKey).orElse(null), KeyType.PUBLIC_KEY,
                                KeyAlgorithm.UNKNOWN, keyLength));
        item.setKeyData(Base64.getEncoder().encodeToString(encodedKey));
        item.setFormat(CryptographyUtil.getPublicKeyFormat(encodedKey));
        item.setFingerprint(fingerprint);
        item.setState(KeyState.ACTIVE);
        item.setEnabled(true);
        item.setCreatedAt(now);
        item.setUpdatedAt(now);
        return item;
    }
}

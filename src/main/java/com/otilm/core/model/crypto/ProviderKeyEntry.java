package com.otilm.core.model.crypto;

import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.connector.cryptography.v2.key.KeyEntryStatus;
import java.util.List;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

/**
 * The connector's entry for one listing position or one requested handle.
 *
 * @param diagnostic the connector's text naming the cause behind the status, or null
 * @param storageName the token's name for the key, or null
 * @param keyPair the key pair, present exactly when the status carries a key
 * @param algorithm the algorithm of a key the entry carries without its key pair, or null when the connector cannot
 * read it
 * @param length key length in bits of a key the entry carries without its key pair, or null when the connector cannot
 * read it or the algorithm does not require a length
 * @param algorithmIdentifier AlgorithmIdentifier naming the parameters of a key the entry carries without its key pair,
 * or null when the connector cannot read them
 * @param createKeyAttributes the connector's create-form values describing the key, or null when it reports none
 */
public record ProviderKeyEntry(KeyEntryStatus status, String diagnostic, String storageName, ProviderKeyPair keyPair,
        KeyAlgorithm algorithm, Integer length, AlgorithmIdentifier algorithmIdentifier,
        List<RequestAttribute> createKeyAttributes) {

    public ProviderKeyEntry {
        createKeyAttributes = createKeyAttributes == null ? null : List.copyOf(createKeyAttributes);
    }

    /** An entry built from the fields a listing and a resolution share. */
    public ProviderKeyEntry(KeyEntryStatus status, String diagnostic, String storageName, ProviderKeyPair keyPair,
            KeyAlgorithm algorithm, Integer length, AlgorithmIdentifier algorithmIdentifier) {
        this(status, diagnostic, storageName, keyPair, algorithm, length, algorithmIdentifier, null);
    }

    public ProviderKeyEntry withCreateKeyAttributes(List<RequestAttribute> values) {
        return new ProviderKeyEntry(status, diagnostic, storageName, keyPair, algorithm, length, algorithmIdentifier,
                values);
    }

    /** An entry whose key, if any, the connector states by algorithm and length alone. */
    public ProviderKeyEntry(KeyEntryStatus status, String diagnostic, String storageName, ProviderKeyPair keyPair,
            KeyAlgorithm algorithm, Integer length) {
        this(status, diagnostic, storageName, keyPair, algorithm, length, null);
    }
}

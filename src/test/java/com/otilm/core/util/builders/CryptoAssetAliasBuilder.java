package com.otilm.core.util.builders;

import com.otilm.core.dao.entity.cbom.CryptoAssetAlias;
import java.time.OffsetDateTime;

/**
 * Builds an operator's decision that merges one asset key into another. Saving it needs an asset under the canonical
 * key.
 */
public final class CryptoAssetAliasBuilder {

    private String absorbedKey = "absorbed-key";
    private String canonicalKey = "canonical-key";
    private String reason = "duplicate";
    private String decidedBy = "operator";
    private OffsetDateTime decidedAt = OffsetDateTime.now();

    public static CryptoAssetAliasBuilder aCryptoAssetAlias() {
        return new CryptoAssetAliasBuilder();
    }

    public CryptoAssetAliasBuilder withAbsorbedKey(String absorbedKey) {
        this.absorbedKey = absorbedKey;
        return this;
    }

    public CryptoAssetAliasBuilder withCanonicalKey(String canonicalKey) {
        this.canonicalKey = canonicalKey;
        return this;
    }

    public CryptoAssetAlias build() {
        CryptoAssetAlias alias = new CryptoAssetAlias();
        alias.setAbsorbedKey(absorbedKey);
        alias.setCanonicalKey(canonicalKey);
        alias.setReason(reason);
        alias.setDecidedBy(decidedBy);
        alias.setDecidedAt(decidedAt);
        return alias;
    }
}

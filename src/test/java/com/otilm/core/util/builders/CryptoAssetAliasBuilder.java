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
        alias.setReason("duplicate");
        alias.setDecidedBy("operator");
        alias.setDecidedAt(OffsetDateTime.now());
        return alias;
    }
}

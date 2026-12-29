package com.otilm.core.dao.repository.cbom;

import com.otilm.core.dao.entity.cbom.CryptoAssetAlias;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

/**
 * The duplicate-repair alias table.
 *
 * <p>
 * Nothing on the keying path calls this interface. {@code CryptoAssetIdentity} routes on the asset type and reads the
 * whole component, and no collaborator at all, so no alias can influence whether a key conforms.
 *
 * <p>
 * A plain {@link JpaRepository} rather than a {@code SecurityFilterRepository}: aliases are an operator repair record,
 * never a listed, object-access-filtered resource.
 */
@Repository
public interface CryptoAssetAliasRepository extends JpaRepository<CryptoAssetAlias, UUID> {

    Optional<CryptoAssetAlias> findByAbsorbedKey(String absorbedKey);

    boolean existsByCanonicalKey(String canonicalKey);
}

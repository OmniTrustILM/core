package com.otilm.core.signing.contentsigning.profile;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.core.dao.entity.signing.SigningProfileVersion;
import com.otilm.core.model.signing.scheme.ManagedSigning;
import com.otilm.core.service.SigningProfileInternalService;
import com.otilm.core.signing.engine.error.SigningEngineException;
import com.otilm.core.signing.engine.resolver.ManagedSchemeResolver;
import com.otilm.core.signing.engine.signer.SignerFactory;
import java.util.Optional;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Component;

/**
 * Uses the timestamp issuer's signer selection, so validation sees the algorithm issuance will use.
 */
@Slf4j
@Component
public class TimestampSourceSignatureAlgorithm {

    private final SigningProfileInternalService signingProfileService;
    private final ManagedSchemeResolver managedSchemeResolver;
    private final SignerFactory signerFactory;

    /** The profile service validates its saves through this class. Lazy injection breaks that cycle. */
    public TimestampSourceSignatureAlgorithm(@Lazy SigningProfileInternalService signingProfileService,
            ManagedSchemeResolver managedSchemeResolver, SignerFactory signerFactory) {
        this.signingProfileService = signingProfileService;
        this.managedSchemeResolver = managedSchemeResolver;
        this.signerFactory = signerFactory;
    }

    /**
     * Reads the scheme of the given version from the database, so the algorithm belongs to the version whose digests
     * the caller checks.
     *
     * @return the algorithm, or empty when the source version cannot be found or its key or certificate cannot be
     * resolved for signing
     */
    public Optional<SignatureAlgorithm> resolve(SigningProfileVersion source) {
        String sourceName = source.getSigningProfile().getName();
        try {
            ManagedSigning scheme = signingProfileService
                    .managedSchemeOf(source.getSigningProfileUuid(), source.getVersion());
            return Optional.of(signerFactory.signatureAlgorithm(managedSchemeResolver.resolve(sourceName, scheme)));
        } catch (SigningEngineException e) {
            log
                    .info("Timestamp source '{}' cannot resolve its signature algorithm: {}", sourceName,
                            e.operatorMessage());
            return Optional.empty();
        } catch (NotFoundException e) {
            log.info("Timestamp source '{}' cannot be loaded: {}", sourceName, e.getMessage());
            return Optional.empty();
        }
    }
}

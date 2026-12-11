package com.otilm.core.service.handler.authority;

import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.config.cache.CacheConfig;
import com.otilm.core.config.cache.ReadThroughCache;
import com.otilm.core.dao.entity.RaProfile;
import java.util.List;
import org.springframework.cache.CacheManager;
import org.springframework.stereotype.Component;

/**
 * Keeps the issuer chain of an RA profile for a short while, for work that only needs to know the issuing certificate,
 * such as building a request. A check that decides whether a request is honoured reads the chain through
 * {@link AuthorityIssuerChain} instead, which asks the authority every time.
 */
@Component
public class AuthorityIssuerChainCache {

    private final AuthorityIssuerChain authorityIssuerChain;
    private final ReadThroughCache cache;

    public AuthorityIssuerChainCache(AuthorityIssuerChain authorityIssuerChain, CacheManager cacheManager) {
        this.authorityIssuerChain = authorityIssuerChain;
        this.cache = ReadThroughCache.from(cacheManager, CacheConfig.ISSUER_CHAIN_CACHE);
    }

    /** The chain with the issuing certificate first; an empty chain is not kept, so the next call asks again. */
    public List<ParsedCertificate> read(RaProfile raProfile, CertificateTypeHandler handler) {
        return cache
                .getOrLoad(raProfile.getUuid(), () -> authorityIssuerChain.read(raProfile, handler),
                        chain -> !chain.isEmpty());
    }
}

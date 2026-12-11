package com.otilm.core.service.handler.authority;

import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.CvcCertificateTypeHandler;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.config.cache.CacheConfig;
import com.otilm.core.config.cache.CacheEvictor;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.util.cache.CacheManagerFixtures;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.cache.CacheManager;

import static com.otilm.core.util.CvcFixtures.read;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthorityIssuerChainCacheTest {

    @Mock
    private AuthorityIssuerChain authorityChain;

    private final CertificateTypeHandler handler = new CvcCertificateTypeHandler();
    private CacheEvictor cacheEvictor;
    private AuthorityIssuerChainCache cache;
    private RaProfile raProfile;
    private List<ParsedCertificate> chain;

    @BeforeEach
    void createTheCache() {
        CacheManager cacheManager = CacheManagerFixtures.configured();
        cacheEvictor = new CacheEvictor();
        cacheEvictor.setCacheManager(cacheManager);
        cache = new AuthorityIssuerChainCache(authorityChain, cacheManager);
        raProfile = new RaProfile();
        raProfile.setUuid(UUID.randomUUID());
        chain = List.of(parsedDv());
    }

    @Test
    void asksTheAuthorityOnce_whenTheChainIsReadTwice() {
        // given
        when(authorityChain.read(raProfile, handler)).thenReturn(chain);

        // when
        List<ParsedCertificate> first = cache.read(raProfile, handler);
        List<ParsedCertificate> second = cache.read(raProfile, handler);

        // then
        assertThat(first).isSameAs(chain);
        assertThat(second).isSameAs(chain);
        verify(authorityChain, times(1)).read(raProfile, handler);
    }

    @Test
    void asksTheAuthorityAgain_whenTheEntryOfTheRaProfileIsEvicted() {
        // given
        when(authorityChain.read(raProfile, handler)).thenReturn(chain);
        cache.read(raProfile, handler);

        // when
        cacheEvictor.evict(CacheConfig.ISSUER_CHAIN_CACHE, raProfile.getUuid());
        cache.read(raProfile, handler);

        // then
        verify(authorityChain, times(2)).read(raProfile, handler);
    }

    @Test
    void keepsNothing_whenTheAuthorityGivesNoChain() {
        // given
        when(authorityChain.read(raProfile, handler)).thenReturn(List.of(), chain);

        // when
        List<ParsedCertificate> first = cache.read(raProfile, handler);
        List<ParsedCertificate> second = cache.read(raProfile, handler);

        // then
        assertThat(first).isEmpty();
        assertThat(second).isSameAs(chain);
        verify(authorityChain, times(2)).read(raProfile, handler);
    }

    @Test
    void keepsTheChainsOfRaProfilesApart_whenTwoProfilesAreRead() {
        // given
        RaProfile another = new RaProfile();
        another.setUuid(UUID.randomUUID());
        List<ParsedCertificate> anotherChain = List.of(parsedDv());
        when(authorityChain.read(raProfile, handler)).thenReturn(chain);
        when(authorityChain.read(another, handler)).thenReturn(anotherChain);

        // when
        List<ParsedCertificate> first = cache.read(raProfile, handler);
        List<ParsedCertificate> second = cache.read(another, handler);

        // then
        assertThat(first).isSameAs(chain);
        assertThat(second).isSameAs(anotherChain);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private ParsedCertificate parsedDv() {
        return handler.parseCertificate(read("dv.cvc-der")).orElseThrow();
    }
}

package com.otilm.core.config.cache;

import com.otilm.core.events.transaction.AfterCommit;
import java.util.function.Predicate;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.stereotype.Component;

/**
 * Spring-managed helper for transaction-safe cache invalidation.
 *
 * <p>
 * When a transaction is active, invalidation is deferred to {@code afterCommit} so a rollback leaves the cache intact.
 * Full clears ({@link #clear}) are deduped per cache name per transaction — bulk operations that trigger multiple
 * mutations result in at most one {@code cache.clear()} call per cache. Key-level evictions ({@link #evict},
 * {@link #evictIf}) are not deduped because they target distinct entries.
 */
@Component
public class CacheEvictor {

    private CacheManager cacheManager;
    private AfterCommit afterCommit;

    @Autowired
    public void setCacheManager(CacheManager cacheManager) {
        this.cacheManager = cacheManager;
    }

    @Autowired
    public void setAfterCommit(AfterCommit afterCommit) {
        this.afterCommit = afterCommit;
    }

    /**
     * Evicts a single key from the named cache. Safe to call inside or outside a transaction.
     */
    public void evict(String cacheName, Object key) {
        Cache cache = cacheManager.getCache(cacheName);
        if (cache == null) {
            return;
        }
        afterCommit.run(() -> cache.evict(key));
    }

    /**
     * Evicts every key of the named read-through cache that matches. Safe to call inside or outside a transaction.
     */
    public void evictIf(String cacheName, Predicate<Object> keyMatches) {
        ReadThroughCache cache = ReadThroughCache.from(cacheManager, cacheName);
        afterCommit.run(() -> cache.evictIf(keyMatches));
    }

    /**
     * Clears the entire named cache. Safe to call inside or outside a transaction.
     */
    public void clear(String cacheName) {
        Cache cache = cacheManager.getCache(cacheName);
        if (cache == null) {
            return;
        }
        afterCommit.runOnce(new CacheClearKey(cacheName), cache::clear);
    }

    private record CacheClearKey(String cacheName) {
    }
}

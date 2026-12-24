package com.otilm.core.integration.migration;

import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.Month;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;

class RaProfileAuthorityBindingMigrationITest extends BaseMigrationTest {

    private static final String MIGRATION = "db/migration/V202612241030__ra_profile_authority_binding.sql";
    private static final LocalDateTime LEGACY_EDIT = LocalDateTime.of(2026, Month.AUGUST, 24, 11, 12, 13);

    @Autowired
    private AuthorityInstanceReferenceRepository authorities;

    @Autowired
    private RaProfileRepository profiles;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Test
    void preservesTheLegacyBoundaryAndRecordsOnlyAuthorityChanges_whenSessionTimeZoneDiffers() throws Exception {
        // given
        var originalAuthority = authorities.save(new AuthorityInstanceReference());
        var alternateAuthority = authorities.save(new AuthorityInstanceReference());
        UUID boundProfile = createProfile(originalAuthority);
        UUID unboundProfile = createProfile(null);
        String migration = new ClassPathResource(MIGRATION).getContentAsString(StandardCharsets.UTF_8);

        new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
            String defaultZone = jdbc.queryForObject("SHOW TimeZone", String.class);
            jdbc.execute("SET LOCAL TIME ZONE 'Pacific/Honolulu'");
            jdbc.execute("ALTER TABLE ra_profile DROP COLUMN authority_bound_since");
            jdbc.execute("ALTER TABLE ra_profile ALTER COLUMN i_upd TYPE TIMESTAMP USING i_upd AT TIME ZONE 'UTC'");
            jdbc.update("UPDATE ra_profile SET i_upd = ? WHERE uuid = ?", LEGACY_EDIT, boundProfile);

            // when
            jdbc.execute(migration);

            // then
            assertThat(boundSince(boundProfile)).isEqualTo(LEGACY_EDIT);
            assertThat(boundSince(unboundProfile)).isNull();
            jdbc
                    .update("UPDATE ra_profile SET description = ?, i_upd = ?, authority_instance_ref_uuid = ? WHERE uuid = ?",
                            "Routine edit", LEGACY_EDIT.plusDays(1), originalAuthority.getUuid(), boundProfile);
            assertThat(boundSince(boundProfile)).isEqualTo(LEGACY_EDIT);

            LocalDateTime beforeMoving = timeInZone(defaultZone);
            setAuthority(boundProfile, alternateAuthority.getUuid());
            LocalDateTime movedAt = boundSince(boundProfile);
            assertThat(movedAt).isBetween(beforeMoving, timeInZone(defaultZone));
            setAuthority(boundProfile, originalAuthority.getUuid());
            assertThat(boundSince(boundProfile)).isAfter(movedAt);

            setAuthority(boundProfile, null);
            assertThat(boundSince(boundProfile)).isNull();
            UUID newProfile = createProfile(originalAuthority);
            assertThat(boundSince(newProfile)).isBetween(beforeMoving, timeInZone(defaultZone));
        });
    }

    private UUID createProfile(AuthorityInstanceReference authority) {
        var profile = new RaProfile();
        profile.setAuthorityInstanceReference(authority);
        return profiles.saveAndFlush(profile).getUuid();
    }

    private void setAuthority(UUID profile, UUID authority) {
        jdbc.update("UPDATE ra_profile SET authority_instance_ref_uuid = ? WHERE uuid = ?", authority, profile);
    }

    private LocalDateTime timeInZone(String zone) {
        return jdbc.queryForObject("SELECT clock_timestamp() AT TIME ZONE ?", LocalDateTime.class, zone);
    }

    private LocalDateTime boundSince(UUID profile) {
        return jdbc
                .queryForObject("SELECT authority_bound_since FROM ra_profile WHERE uuid = ?", LocalDateTime.class,
                        profile);
    }
}

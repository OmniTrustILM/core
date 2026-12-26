package com.otilm.core.integration.migration;

import com.otilm.core.util.BaseSpringBootTest;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.Month;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.assertThat;

@Transactional
class ScepRenewalTransactionScopeMigrationITest extends BaseSpringBootTest {

    private static final String MIGRATION = "db/migration/V202612241000__scep_renewal_transaction_binding.sql";
    private static final LocalDateTime LEGACY_EDIT = LocalDateTime.of(2026, Month.AUGUST, 24, 11, 12, 13);

    @Autowired
    private JdbcTemplate jdbc;

    @Test
    void preservesLegacyRowsAndInserts_whenAddingSignerScopeAndAuthorityRevisions() throws Exception {
        // given
        jdbc.execute("""
                CREATE TEMP TABLE scep_transaction (
                    scep_profile_uuid uuid NOT NULL,
                    transaction_id varchar NOT NULL
                ) ON COMMIT DROP
                """);
        jdbc.execute("""
                CREATE TEMP TABLE ra_profile (
                    uuid uuid PRIMARY KEY,
                    authority_instance_ref_uuid uuid,
                    i_upd timestamp NOT NULL
                ) ON COMMIT DROP
                """);
        jdbc.execute("""
                CREATE TEMP TABLE certificate_protocol_association (
                    certificate_uuid uuid PRIMARY KEY,
                    protocol varchar NOT NULL,
                    protocol_profile_uuid uuid
                ) ON COMMIT DROP
                """);
        jdbc.execute("SET LOCAL search_path TO pg_temp");
        jdbc.execute("SET LOCAL TIME ZONE 'Pacific/Honolulu'");
        UUID scepProfile = UUID.randomUUID();
        UUID boundProfile = UUID.randomUUID();
        UUID unboundProfile = UUID.randomUUID();
        UUID authority = UUID.randomUUID();
        UUID enrollment = UUID.randomUUID();
        insertLegacyTransaction(scepProfile);
        insertLegacyProfile(boundProfile, authority);
        insertLegacyProfile(unboundProfile, null);
        insertLegacyAssociation(enrollment, scepProfile);

        // when
        jdbc.execute(new ClassPathResource(MIGRATION).getContentAsString(StandardCharsets.UTF_8));
        insertLegacyTransaction(scepProfile);
        UUID laterProfile = UUID.randomUUID();
        UUID laterEnrollment = UUID.randomUUID();
        insertLegacyProfile(laterProfile, authority);
        insertLegacyAssociation(laterEnrollment, scepProfile);
        int firstRenewal = insertRenewal(scepProfile, "first");
        int subsequentRenewal = insertRenewal(scepProfile, "second");
        int duplicateRenewal = insertRenewal(scepProfile, "first");
        jdbc.update("UPDATE ra_profile SET i_upd = ? WHERE uuid = ?", LEGACY_EDIT.plusDays(1), boundProfile);

        // then
        assertThat(firstRenewal).isOne();
        assertThat(subsequentRenewal).isOne();
        assertThat(duplicateRenewal).isZero();
        assertThat(jdbc.queryForList("SELECT renewal_signer_fingerprint FROM scep_transaction", String.class))
                .containsExactlyInAnyOrder(null, null, "first", "second");
        assertThat(jdbc
                .queryForObject("SELECT authority_bound_since FROM ra_profile WHERE uuid = ?", LocalDateTime.class,
                        boundProfile))
                .isEqualTo(LEGACY_EDIT);
        assertThat(jdbc.queryForList("SELECT uuid FROM ra_profile WHERE authority_bound_since IS NULL", UUID.class))
                .containsExactlyInAnyOrder(unboundProfile, laterProfile);
        assertThat(
                jdbc.queryForList("SELECT uuid FROM ra_profile WHERE authority_binding_revision IS NULL", UUID.class))
                .containsExactlyInAnyOrder(boundProfile, unboundProfile, laterProfile);
        assertThat(jdbc.queryForList("""
                SELECT certificate_uuid FROM certificate_protocol_association
                WHERE scep_renewal_ra_profile_uuid IS NULL AND scep_renewal_authority_uuid IS NULL
                    AND scep_renewal_authority_revision IS NULL
                """, UUID.class)).containsExactlyInAnyOrder(enrollment, laterEnrollment);
    }

    private void insertLegacyTransaction(UUID profile) {
        jdbc.update("INSERT INTO scep_transaction (scep_profile_uuid, transaction_id) VALUES (?, 'shared')", profile);
    }

    private void insertLegacyProfile(UUID profile, UUID authority) {
        jdbc
                .update("INSERT INTO ra_profile (uuid, authority_instance_ref_uuid, i_upd) VALUES (?, ?, ?)", profile,
                        authority, LEGACY_EDIT);
    }

    private void insertLegacyAssociation(UUID certificate, UUID profile) {
        jdbc
                .update("INSERT INTO certificate_protocol_association (certificate_uuid, protocol, protocol_profile_uuid) VALUES (?, 'SCEP', ?)",
                        certificate, profile);
    }

    private int insertRenewal(UUID profile, String fingerprint) {
        return jdbc.update("""
                INSERT INTO scep_transaction (scep_profile_uuid, transaction_id, renewal, renewal_signer_fingerprint)
                VALUES (?, 'shared', TRUE, ?)
                ON CONFLICT (scep_profile_uuid, transaction_id, renewal_signer_fingerprint) DO NOTHING
                """, profile, fingerprint);
    }
}

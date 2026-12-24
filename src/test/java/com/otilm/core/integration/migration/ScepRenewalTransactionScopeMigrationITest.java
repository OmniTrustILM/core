package com.otilm.core.integration.migration;

import com.otilm.core.util.BaseSpringBootTest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.assertThat;

@Transactional
class ScepRenewalTransactionScopeMigrationITest extends BaseSpringBootTest {

    @Autowired
    private JdbcTemplate jdbc;

    @Test
    void preservesExistingBindingsAndAllowsAnotherSigner_whenTheConstraintIsMigrated() throws IOException {
        // given
        jdbc.execute("""
                CREATE TEMP TABLE scep_transaction (
                    scep_profile_uuid uuid NOT NULL,
                    transaction_id varchar NOT NULL
                ) ON COMMIT DROP
                """);
        jdbc.execute("SET LOCAL search_path TO pg_temp");
        jdbc.execute(migration("V202612241000__scep_renewal_transaction_binding.sql"));
        UUID profile = UUID.randomUUID();
        jdbc.update("INSERT INTO scep_transaction (scep_profile_uuid, transaction_id) VALUES (?, 'shared')", profile);
        jdbc.update("""
                INSERT INTO scep_transaction (scep_profile_uuid, transaction_id, renewal, renewal_signer_fingerprint)
                VALUES (?, 'shared', TRUE, 'first')
                """, profile);

        // when
        jdbc.execute(migration("V202612241100__scope_scep_renewal_transactions_by_signer.sql"));
        int subsequentRenewal = insertRenewal(profile, "second");
        int duplicateRenewal = insertRenewal(profile, "first");

        // then
        assertThat(subsequentRenewal).isOne();
        assertThat(duplicateRenewal).isZero();
        assertThat(jdbc.queryForList("SELECT renewal_signer_fingerprint FROM scep_transaction", String.class))
                .containsExactlyInAnyOrder(null, "first", "second");
    }

    private int insertRenewal(UUID profile, String fingerprint) {
        return jdbc.update("""
                INSERT INTO scep_transaction (scep_profile_uuid, transaction_id, renewal, renewal_signer_fingerprint)
                VALUES (?, 'shared', TRUE, ?)
                ON CONFLICT (scep_profile_uuid, transaction_id, renewal_signer_fingerprint) DO NOTHING
                """, profile, fingerprint);
    }

    private static String migration(String file) throws IOException {
        return new ClassPathResource("db/migration/" + file).getContentAsString(StandardCharsets.UTF_8);
    }
}

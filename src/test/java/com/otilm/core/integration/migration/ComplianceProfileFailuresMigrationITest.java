package com.otilm.core.integration.migration;

import com.otilm.core.util.BaseSpringBootTest;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.assertThat;

@Transactional
class ComplianceProfileFailuresMigrationITest extends BaseSpringBootTest {

    @Autowired
    private JdbcTemplate jdbc;

    @Test
    void leavesStoredSummariesIntactAndAcceptsOlderWriters_whenAddingProfileFailures() throws Exception {
        // given
        var tables = List.of("certificate", "certificate_request", "cryptographic_key_item", "secret");
        jdbc.execute("SET LOCAL search_path TO pg_temp");
        for (String table : tables) {
            jdbc.execute("CREATE TEMP TABLE " + table + " (compliance_result jsonb) ON COMMIT DROP");
            jdbc.update("INSERT INTO " + table + " VALUES ('{\"status\":\"nok\"}')");
        }
        String migration = new ClassPathResource("db/migration/V202612180026__compliance_profile_failures.sql")
                .getContentAsString(StandardCharsets.UTF_8);

        // when
        jdbc.execute(migration);
        for (String table : tables) {
            jdbc.update("INSERT INTO " + table + " (compliance_result) VALUES ('{\"status\":\"ok\"}')");
        }

        // then
        for (String table : tables) {
            assertThat(jdbc
                    .queryForList("SELECT compliance_result->>'status' FROM " + table
                            + " WHERE compliance_profile_failures IS NULL", String.class))
                    .containsExactlyInAnyOrder("nok", "ok");
        }
    }
}

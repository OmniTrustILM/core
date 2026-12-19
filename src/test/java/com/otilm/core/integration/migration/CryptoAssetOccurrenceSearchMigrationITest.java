package com.otilm.core.integration.migration;

import com.otilm.core.util.BaseSpringBootTest;
import java.nio.charset.StandardCharsets;
import java.sql.ResultSet;
import javax.sql.DataSource;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;

import static org.assertj.core.api.Assertions.assertThat;

class CryptoAssetOccurrenceSearchMigrationITest extends BaseSpringBootTest {

    private static final String MIGRATION = "db/migration/V202612151308__crypto_asset_occurrence_search.sql";

    @Autowired
    private DataSource dataSource;

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void reoffersCurrentContributions_whenUpgrading(boolean seeded) throws Exception {
        // given
        try (var connection = dataSource.getConnection(); var sql = connection.createStatement()) {
            connection.setAutoCommit(false);
            try {
                sql.execute("""
                        CREATE SCHEMA occurrence_search_migration_check;
                        SET LOCAL search_path TO occurrence_search_migration_check;
                        CREATE TABLE cbom (
                            uuid UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                            serial_number TEXT NOT NULL,
                            version INT NOT NULL,
                            asset_sync_state TEXT NOT NULL,
                            asset_sync_content_refusals INT NOT NULL
                        );
                        CREATE TABLE crypto_asset_source (
                            uuid UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                            cbom_uuid UUID NOT NULL REFERENCES cbom (uuid)
                        );
                        """);
                if (seeded) {
                    sql.execute("""
                            INSERT INTO cbom (serial_number, version, asset_sync_state, asset_sync_content_refusals)
                            VALUES ('serial', 1, 'SYNCED', 2), ('serial', 2, 'SYNCED', 2),
                                   ('without-contribution', 1, 'SYNCED', 2), ('failed', 1, 'FAILED', 2);
                            INSERT INTO crypto_asset_source (cbom_uuid)
                            SELECT uuid FROM cbom WHERE serial_number IN ('serial', 'failed');
                            """);
                }

                // when
                sql.execute(new ClassPathResource(MIGRATION).getContentAsString(StandardCharsets.UTF_8));

                // then
                try (ResultSet rows = sql.executeQuery("""
                        SELECT count(s.application) AS projected_subjects,
                               (SELECT count(*) FROM crypto_asset_search_occurrence) AS projected_occurrences,
                               (SELECT count(*) FROM cbom WHERE asset_sync_state = 'PENDING') AS pending,
                               (SELECT count(*) FROM cbom WHERE serial_number = 'serial' AND version = 2
                                    AND asset_sync_state = 'PENDING' AND asset_sync_content_refusals = 0)
                                    AS reoffered
                        FROM crypto_asset_source s
                        """)) {
                    assertThat(rows.next()).isTrue();
                    assertThat(rows.getInt("projected_subjects")).isZero();
                    assertThat(rows.getInt("projected_occurrences")).isZero();
                    assertThat(rows.getInt("pending")).isEqualTo(seeded ? 1 : 0);
                    assertThat(rows.getInt("reoffered")).isEqualTo(seeded ? 1 : 0);
                }
            } finally {
                connection.rollback();
            }
        }
    }
}

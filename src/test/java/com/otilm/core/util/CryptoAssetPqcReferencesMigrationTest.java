package com.otilm.core.util;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.core.io.ClassPathResource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Testcontainers
class CryptoAssetPqcReferencesMigrationTest {

    private static final String ORIGINAL_REFERENCES = "202609291200";
    private static final String CERTIFICATE_FACTS = "202612160920";
    private static final String ALGORITHM_REFERENCES = "202612161240";

    @Container
    private static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:15-alpine");

    @TempDir
    private Path scripts;

    @BeforeEach
    void copyInventoryMigrations() throws IOException {
        Files.writeString(scripts.resolve("V1__cbom_header.sql"), """
                CREATE TABLE cbom (
                    uuid UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                    serial_number TEXT NOT NULL,
                    version INT NOT NULL,
                    asset_sync_content_refusals INT NOT NULL DEFAULT 0
                );
                """);
        for (String file : List
                .of("V202608271000__crypto_asset_inventory.sql",
                        "V" + ORIGINAL_REFERENCES + "__crypto_asset_pqc_references.sql",
                        "V202612151308__crypto_asset_occurrence_search.sql",
                        "V" + CERTIFICATE_FACTS + "__crypto_asset_source_certificate_facts.sql",
                        "V" + ALGORITHM_REFERENCES + "__crypto_asset_pqc_algorithm_references.sql")) {
            try (var source = new ClassPathResource("db/migration/" + file).getInputStream()) {
                Files.copy(source, scripts.resolve(file));
            }
        }
    }

    @Test
    void acceptsNewReferenceKinds_whenInventoryIsFresh() throws SQLException {
        String schema = "fresh_inventory";
        Flyway flyway = flyway(schema, ALGORITHM_REFERENCES);

        flyway.migrate();
        assertThat(values(schema, "SELECT asset_sync_state FROM cbom")).isEmpty();
        assertReferenceKinds(schema);
    }

    @Test
    void requeuesCurrentContributionsOnce_whenInventoryIsUpgraded() throws SQLException {
        String schema = "upgraded_inventory";
        flyway(schema, ORIGINAL_REFERENCES).migrate();
        execute(schema,
                """
                        INSERT INTO crypto_asset (uuid, identity_key, ruleset_version, asset_type, i_cre, i_upd,
                            input_revision, pqc_evaluated_revision)
                        SELECT gen_random_uuid(), type, 3, type, now(), now(), 12, 12
                        FROM unnest(ARRAY['ALGORITHM', 'RELATED_CRYPTO_MATERIAL', 'CERTIFICATE', 'PROTOCOL']) AS entry(type);
                        INSERT INTO cbom (serial_number, version, asset_sync_state, assets_synced_at, asset_sync_content_refusals)
                        VALUES ('replayed', 1, 'SYNCED', now(), 2), ('replayed', 2, 'SYNCED', now(), 2);
                        INSERT INTO crypto_asset_source (uuid, asset_uuid, cbom_uuid, first_seen_at, last_seen_at)
                        SELECT gen_random_uuid(), a.uuid, c.uuid, now(), now()
                        FROM crypto_asset a CROSS JOIN cbom c WHERE a.asset_type = 'RELATED_CRYPTO_MATERIAL';
                        """);
        flyway(schema, CERTIFICATE_FACTS).migrate();
        assertThat(states(schema)).containsExactly("replayed/1/SYNCED/2", "replayed/2/PENDING/0");
        execute(schema,
                """
                        INSERT INTO cbom (serial_number, version, asset_sync_state, assets_synced_at, asset_sync_content_refusals)
                        VALUES ('current-key', 1, 'SYNCED', now(), 2), ('current-key', 2, 'PENDING', NULL, 0),
                               ('current-protocol', 1, 'SYNCED', now(), 2), ('certificate-only', 1, 'SYNCED', now(), 2),
                               ('algorithm-only', 1, 'SYNCED', now(), 2), ('no-sources', 1, 'SYNCED', now(), 2),
                               ('failed', 1, 'FAILED', NULL, 2);
                        INSERT INTO crypto_asset_source (uuid, asset_uuid, cbom_uuid, first_seen_at, last_seen_at)
                        SELECT gen_random_uuid(), a.uuid, c.uuid, now(), now()
                        FROM (VALUES ('current-key', 'RELATED_CRYPTO_MATERIAL'), ('current-protocol', 'PROTOCOL'),
                                     ('failed', 'PROTOCOL'), ('certificate-only', 'CERTIFICATE'), ('algorithm-only', 'ALGORITHM'))
                            AS source(serial, type)
                        JOIN cbom c ON c.serial_number = source.serial AND c.version = 1
                        JOIN crypto_asset a ON a.asset_type = source.type;
                        INSERT INTO crypto_asset_reference (uuid, source_uuid, kind, ordinal, ref)
                        SELECT gen_random_uuid(), s.uuid, 'SUBJECT_PUBLIC_KEY', 0, 'legacy-key'
                        FROM crypto_asset_source s JOIN cbom c ON c.uuid = s.cbom_uuid
                        WHERE c.serial_number = 'certificate-only';
                        """);

        Flyway flyway = flyway(schema, ALGORITHM_REFERENCES);
        assertThat(flyway.migrate().migrationsExecuted).isEqualTo(1);
        assertThat(flyway.migrate().migrationsExecuted).isZero();

        assertThat(states(schema))
                .containsExactly("algorithm-only/1/SYNCED/2", "certificate-only/1/SYNCED/2", "current-key/1/PENDING/0",
                        "current-key/2/PENDING/0", "current-protocol/1/PENDING/0", "failed/1/FAILED/2",
                        "no-sources/1/SYNCED/2", "replayed/1/SYNCED/2", "replayed/2/PENDING/0");
        assertThat(values(schema, """
                SELECT concat_ws('/', asset_type, input_revision, pqc_evaluated_revision)
                FROM crypto_asset ORDER BY asset_type
                """))
                .containsExactly("ALGORITHM/12/12", "CERTIFICATE/13/12", "PROTOCOL/13/12",
                        "RELATED_CRYPTO_MATERIAL/13/12");
        assertThat(values(schema, "SELECT ref FROM crypto_asset_reference")).containsExactly("legacy-key");
        assertThat(values(schema, "SELECT count(*)::text FROM crypto_asset_source")).containsExactly("7");
        assertReferenceKinds(schema);
    }

    private Flyway flyway(String schema, String target) {
        return Flyway
                .configure()
                .dataSource(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword())
                .defaultSchema(schema)
                .locations("filesystem:" + scripts)
                .target(target)
                .load();
    }

    private static void assertReferenceKinds(String schema) throws SQLException {
        execute(schema, """
                INSERT INTO cbom (serial_number, version) VALUES ('new-kinds', 1);
                INSERT INTO crypto_asset (uuid, identity_key, ruleset_version, asset_type, i_cre, i_upd)
                VALUES (gen_random_uuid(), 'new-key', 4, 'RELATED_CRYPTO_MATERIAL', now(), now());
                INSERT INTO crypto_asset_source (uuid, asset_uuid, cbom_uuid, first_seen_at, last_seen_at)
                SELECT gen_random_uuid(), a.uuid, c.uuid, now(), now() FROM crypto_asset a CROSS JOIN cbom c
                WHERE a.identity_key = 'new-key' AND c.serial_number = 'new-kinds';
                INSERT INTO crypto_asset_reference (uuid, source_uuid, kind, ordinal, ref)
                SELECT gen_random_uuid(), s.uuid, new_ref.kind, 0, 'algorithm'
                FROM crypto_asset_source s JOIN cbom c ON c.uuid = s.cbom_uuid CROSS JOIN
                    (VALUES ('KEY_ALGORITHM'), ('PROTOCOL_ALGORITHM'), ('IKEV2_KEY_EXCHANGE')) AS new_ref(kind)
                WHERE c.serial_number = 'new-kinds';
                """);
        assertThat(values(schema, "SELECT kind FROM crypto_asset_reference WHERE ref = 'algorithm' ORDER BY kind"))
                .containsExactly("IKEV2_KEY_EXCHANGE", "KEY_ALGORITHM", "PROTOCOL_ALGORITHM");
        assertThatThrownBy(() -> execute(schema, "UPDATE crypto_asset_reference SET kind = 'INVALID'"))
                .isInstanceOf(SQLException.class)
                .hasMessageContaining("ck_crypto_asset_reference_kind");
    }

    private static List<String> states(String schema) throws SQLException {
        return values(schema, """
                SELECT concat_ws('/', serial_number, version, asset_sync_state, asset_sync_content_refusals)
                FROM cbom ORDER BY serial_number, version
                """);
    }

    private static void execute(String schema, String sql) throws SQLException {
        try (var connection = DriverManager
                .getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
                var statement = connection.createStatement()) {
            connection.setSchema(schema);
            statement.execute(sql);
        }
    }

    private static List<String> values(String schema, String sql) throws SQLException {
        try (var connection = DriverManager
                .getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
                var statement = connection.createStatement()) {
            connection.setSchema(schema);
            try (var result = statement.executeQuery(sql)) {
                List<String> values = new ArrayList<>();
                while (result.next()) {
                    values.add(result.getString(1));
                }
                return values;
            }
        }
    }
}

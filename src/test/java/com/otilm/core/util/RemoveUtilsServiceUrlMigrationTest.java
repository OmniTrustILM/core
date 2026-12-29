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

@Testcontainers
class RemoveUtilsServiceUrlMigrationTest {

    private static final String SETTINGS_TABLE = "202302172125";
    private static final String REMOVAL = "202612290900";

    @Container
    private static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:15-alpine");

    @TempDir
    private Path scripts;

    @BeforeEach
    void copySettingMigrations() throws IOException {
        for (String file : List
                .of("V" + SETTINGS_TABLE + "__settings.sql", "V" + REMOVAL + "__remove_utils_service_url.sql")) {
            try (var source = new ClassPathResource("db/migration/" + file).getInputStream()) {
                Files.copy(source, scripts.resolve(file));
            }
        }
    }

    @Test
    void deletesOnlyTheStoredUtilsServiceUrl() throws Exception {
        // given
        configureFlyway(SETTINGS_TABLE).migrate();
        execute("""
                INSERT INTO setting (uuid, i_author, i_cre, i_upd, section, category, name, value)
                SELECT gen_random_uuid(), 'test', now(), now(), 'PLATFORM', entry.category, entry.name, 'http://stored'
                FROM (VALUES ('utils', 'utilsServiceUrl'), ('utils', 'cbomRepositoryUrl'),
                             ('certificates', 'utilsServiceUrl')) AS entry(category, name);
                """);

        // when
        configureFlyway(REMOVAL).migrate();

        // then
        assertThat(readStoredSettings()).containsExactly("certificates/utilsServiceUrl", "utils/cbomRepositoryUrl");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private Flyway configureFlyway(String target) {
        return Flyway
                .configure()
                .dataSource(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword())
                .locations("filesystem:" + scripts)
                .target(target)
                .load();
    }

    private static void execute(String sql) throws SQLException {
        try (var connection = DriverManager
                .getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
                var statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    private static List<String> readStoredSettings() throws SQLException {
        try (var connection = DriverManager
                .getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
                var statement = connection.createStatement();
                var result = statement
                        .executeQuery("SELECT concat_ws('/', category, name) FROM setting ORDER BY category, name")) {
            List<String> settings = new ArrayList<>();
            while (result.next()) {
                settings.add(result.getString(1));
            }
            return settings;
        }
    }
}

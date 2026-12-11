package com.otilm.core.integration.migration;

import com.otilm.core.util.BaseSpringBootTest;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.assertThat;

@Transactional
class DiscoveryCertificateTypeMigrationITest extends BaseSpringBootTest {

    @Autowired
    private JdbcTemplate jdbc;

    @Test
    void defaultsExistingRowsAndOlderWritersToX509_whenAddingTheStagedType() throws Exception {
        // given
        jdbc.execute("CREATE TEMP TABLE discovery_certificate (serial_number varchar NOT NULL) ON COMMIT DROP");
        jdbc.execute("SET LOCAL search_path TO pg_temp");
        jdbc.update("INSERT INTO discovery_certificate (serial_number) VALUES ('1')");
        String migration = new ClassPathResource("db/migration/V202612081200__discovery_certificate_type.sql")
                .getContentAsString(StandardCharsets.UTF_8);

        // when
        jdbc.execute(migration);
        jdbc.update("INSERT INTO discovery_certificate (serial_number) VALUES ('2')");
        jdbc
                .update("INSERT INTO discovery_certificate (serial_number, certificate_type) VALUES ('SEILMDV00001', 'CVC')");

        // then
        assertThat(jdbc
                .queryForList("SELECT certificate_type FROM discovery_certificate ORDER BY serial_number",
                        String.class))
                .containsExactly("X.509", "X.509", "CVC");
    }
}

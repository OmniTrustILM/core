package com.otilm.core.integration.migration;

import com.otilm.core.util.BaseSpringBootTest;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;

import static org.assertj.core.api.Assertions.assertThat;

class CryptoAssetCertificateFactsMigrationITest extends BaseSpringBootTest {

    @Autowired
    private DataSource dataSource;

    @Test
    void addsNullableCertificateFacts_whenAnExistingSourceHasOnlyRetainedProperties() throws Exception {
        // given
        String subject = "CN=legacy.example";
        String migration = new ClassPathResource(
                "db/migration/V202612160920__crypto_asset_source_certificate_facts.sql")
                .getContentAsString(StandardCharsets.UTF_8);
        try (Connection connection = dataSource.getConnection()) {
            connection.setAutoCommit(false);
            try (Statement statement = connection.createStatement()) {
                statement
                        .execute(
                                "CREATE TEMP TABLE crypto_asset_source (original_crypto_properties JSONB) ON COMMIT DROP");
                statement.execute("SET LOCAL search_path TO pg_temp");
                statement.execute("""
                        INSERT INTO crypto_asset_source (original_crypto_properties)
                        VALUES ('{"certificateProperties":{"subjectName":"%s"}}')
                        """.formatted(subject));

                // when
                statement.execute(migration);

                // then
                try (ResultSet rows = statement.executeQuery("""
                        SELECT original_crypto_properties #>> '{certificateProperties,subjectName}',
                               certificate_identity_facts IS NULL
                        FROM crypto_asset_source
                        """)) {
                    assertThat(rows.next()).isTrue();
                    assertThat(rows.getString(1)).isEqualTo(subject);
                    assertThat(rows.getBoolean(2)).isTrue();
                    assertThat(rows.next()).isFalse();
                }
            } finally {
                connection.rollback();
            }
        }
    }
}

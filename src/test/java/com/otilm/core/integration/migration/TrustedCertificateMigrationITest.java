package com.otilm.core.integration.migration;

import com.otilm.api.model.core.certificate.CertificateSubjectType;
import com.otilm.core.dao.repository.CertificateRepository;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.Statement;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Runs the trusted certificate migration over certificates stored before it: every certificate trusted as a CA becomes
 * a trust row with the validation purpose, and nothing else changes.
 */
class TrustedCertificateMigrationITest extends BaseMigrationTest {

    private static final String MIGRATION_RESOURCE = "db/migration/V202611240015__trusted_certificate.sql";

    @Autowired
    private DataSource dataSource;
    @Autowired
    private CertificateRepository certificateRepository;

    @Test
    void createsOneValidationTrustRowPerTrustedCa_whenMigrating() throws Exception {
        // given
        UUID trustedRootUuid = certificateRepository
                .save(aCertificate().withSubjectType(CertificateSubjectType.ROOT_CA).withTrustedCa(true).build())
                .getUuid();
        certificateRepository
                .save(aCertificate()
                        .withSubjectType(CertificateSubjectType.INTERMEDIATE_CA)
                        .withTrustedCa(false)
                        .build());
        certificateRepository.save(aCertificate().withSubjectType(CertificateSubjectType.END_ENTITY).build());
        var jdbc = new JdbcTemplate(dataSource);
        dropTrustTables(jdbc);

        // when
        runMigration();

        // then
        assertThat(jdbc.queryForObject("SELECT count(*) FROM trusted_certificate", Integer.class)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT certificate_uuid FROM trusted_certificate", UUID.class))
                .isEqualTo(trustedRootUuid);
        assertThat(jdbc
                .queryForObject("SELECT validation AND NOT platform AND NOT platform_removal_pending "
                        + "FROM trusted_certificate", Boolean.class))
                .isTrue();
        assertThat(jdbc
                .queryForObject("SELECT trusted_ca FROM certificate WHERE uuid = ?", Boolean.class, trustedRootUuid))
                .isTrue();
        assertThat(jdbc.queryForObject("SELECT array_to_string(purposes, ',') FROM trusted_certificate", String.class))
                .isEqualTo("VALIDATION");
        assertThat(jdbc.queryForObject("SELECT initial_import_done FROM trusted_certificate_sync", Boolean.class))
                .isFalse();
        assertThat(jdbc
                .queryForObject("SELECT last_apply_deployment_id IS NULL AND last_apply_state IS NULL "
                        + "AND last_apply_started_at IS NULL AND last_apply_finished_at IS NULL "
                        + "FROM trusted_certificate_sync", Boolean.class))
                .isTrue();
    }

    @Test
    void derivesThePurposesFromTheFlags_whenARowIsStored() throws Exception {
        // given
        UUID validationOnly = persistCertificate();
        UUID platformOnly = persistCertificate();
        UUID validationAndPlatform = persistCertificate();
        UUID removalPending = persistCertificate();
        var jdbc = new JdbcTemplate(dataSource);
        dropTrustTables(jdbc);
        runMigration();

        // when
        insertTrustRow(jdbc, validationOnly, true, false, false);
        insertTrustRow(jdbc, platformOnly, false, true, false);
        insertTrustRow(jdbc, validationAndPlatform, true, true, false);
        insertTrustRow(jdbc, removalPending, false, false, true);

        // then
        assertThat(readPurposes(jdbc, validationOnly)).isEqualTo("VALIDATION");
        assertThat(readPurposes(jdbc, platformOnly)).isEqualTo("PLATFORM");
        assertThat(readPurposes(jdbc, validationAndPlatform)).isEqualTo("VALIDATION,PLATFORM");
        assertThat(readPurposes(jdbc, removalPending)).isEmpty();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private UUID persistCertificate() {
        return certificateRepository.save(aCertificate().build()).getUuid();
    }

    private static void dropTrustTables(JdbcTemplate jdbc) {
        jdbc.execute("DROP TABLE IF EXISTS trusted_certificate_sync");
        jdbc.execute("DROP TABLE IF EXISTS trusted_certificate");
    }

    private static void insertTrustRow(JdbcTemplate jdbc, UUID certificateUuid, boolean validation, boolean platform,
            boolean removalPending) {
        jdbc
                .update("INSERT INTO trusted_certificate (uuid, certificate_uuid, validation, platform, "
                        + "platform_removal_pending, created_at, updated_at) VALUES (?, ?, ?, ?, ?, now(), now())",
                        UUID.randomUUID(), certificateUuid, validation, platform, removalPending);
    }

    private static String readPurposes(JdbcTemplate jdbc, UUID certificateUuid) {
        return jdbc
                .queryForObject("SELECT array_to_string(purposes, ',') FROM trusted_certificate "
                        + "WHERE certificate_uuid = ?", String.class, certificateUuid);
    }

    private void runMigration() throws Exception {
        String migration = new ClassPathResource(MIGRATION_RESOURCE).getContentAsString(StandardCharsets.UTF_8);
        try (Connection connection = dataSource.getConnection(); Statement statement = connection.createStatement()) {
            statement.execute(migration);
        }
    }
}

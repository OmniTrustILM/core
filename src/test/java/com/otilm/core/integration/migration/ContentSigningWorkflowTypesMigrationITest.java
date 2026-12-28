package com.otilm.core.integration.migration;

import com.otilm.api.model.client.signing.profile.scheme.SigningScheme;
import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.core.dao.entity.signing.SigningProfile;
import com.otilm.core.dao.entity.signing.SigningProfileVersion;
import com.otilm.core.dao.repository.signing.SigningProfileRepository;
import com.otilm.core.dao.repository.signing.SigningProfileVersionRepository;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;

import static org.assertj.core.api.Assertions.assertThat;

class ContentSigningWorkflowTypesMigrationITest extends BaseMigrationTest {

    private static final String MIGRATION_RESOURCE = "db/migration/V202612261000__content_signing_workflow_types.sql";

    @Autowired
    private DataSource dataSource;
    @Autowired
    private SigningProfileRepository profileRepository;
    @Autowired
    private SigningProfileVersionRepository profileVersionRepository;

    @ParameterizedTest
    @CsvSource(nullValues = "none",
            value = {
                    "pades, DOCUMENT_SIGNING",
                    "xades, DOCUMENT_SIGNING",
                    "cades, DOCUMENT_SIGNING",
                    "jades, DOCUMENT_SIGNING",
                    "PAdES, DOCUMENT_SIGNING",
                    "mrtd-sod, CUSTOM_SIGNING",
                    "none, CUSTOM_SIGNING"})
    void retypesTheProfileAndItsVersionByFamily_whenTheyAreContentSigning(String family, String migratedType)
            throws Exception {
        // given
        SigningProfile profile = insertProfile(SigningWorkflowType.DOCUMENT_SIGNING, 1);
        UUID versionUuid = insertVersion(profile, 1, SigningWorkflowType.DOCUMENT_SIGNING, family);
        try (Connection connection = dataSource.getConnection()) {
            restoreOldType(connection, profile);

            // when
            runMigration(connection);

            // then
            assertThat(readVersionType(connection, versionUuid)).isEqualTo(migratedType);
            assertThat(readProfileType(connection, profile)).isEqualTo(migratedType);
        }
    }

    @Test
    void retypesEachVersionByItsOwnFamily_whenTheFamilyChangedBetweenVersions() throws Exception {
        // given
        SigningProfile profile = insertProfile(SigningWorkflowType.DOCUMENT_SIGNING, 2);
        UUID supersededUuid = insertVersion(profile, 1, SigningWorkflowType.DOCUMENT_SIGNING, "pades");
        UUID latestUuid = insertVersion(profile, 2, SigningWorkflowType.DOCUMENT_SIGNING, "mrtd-sod");
        try (Connection connection = dataSource.getConnection()) {
            restoreOldType(connection, profile);

            // when
            runMigration(connection);

            // then
            assertThat(readVersionType(connection, supersededUuid)).isEqualTo("DOCUMENT_SIGNING");
            assertThat(readVersionType(connection, latestUuid)).isEqualTo("CUSTOM_SIGNING");
            assertThat(readProfileType(connection, profile)).isEqualTo("CUSTOM_SIGNING");
        }
    }

    @Test
    void retypesEachProfileByItsOwnVersion_whenTwoProfilesShareAVersionNumber() throws Exception {
        // given
        SigningProfile documentProfile = insertProfile(SigningWorkflowType.DOCUMENT_SIGNING, 1);
        insertVersion(documentProfile, 1, SigningWorkflowType.DOCUMENT_SIGNING, "pades");
        SigningProfile customProfile = insertProfile(SigningWorkflowType.DOCUMENT_SIGNING, 1);
        insertVersion(customProfile, 1, SigningWorkflowType.DOCUMENT_SIGNING, "mrtd-sod");
        try (Connection connection = dataSource.getConnection()) {
            restoreOldType(connection, documentProfile);
            restoreOldType(connection, customProfile);

            // when
            runMigration(connection);

            // then
            assertThat(readProfileType(connection, documentProfile)).isEqualTo("DOCUMENT_SIGNING");
            assertThat(readProfileType(connection, customProfile)).isEqualTo("CUSTOM_SIGNING");
        }
    }

    @Test
    void changesOnlyTheType_whenTheProfileIsContentSigning() throws Exception {
        // given
        SigningProfile profile = insertProfile(SigningWorkflowType.DOCUMENT_SIGNING, 2);
        insertVersion(profile, 1, SigningWorkflowType.DOCUMENT_SIGNING, "pades");
        insertVersion(profile, 2, SigningWorkflowType.DOCUMENT_SIGNING, "pades");
        try (Connection connection = dataSource.getConnection()) {
            restoreOldType(connection, profile);
            String before = readSettingsBesidesType(connection, profile);

            // when
            runMigration(connection);

            // then
            assertThat(readSettingsBesidesType(connection, profile)).isEqualTo(before);
        }
    }

    @ParameterizedTest
    @EnumSource(value = SigningWorkflowType.class, names = {"RAW_SIGNING", "TIMESTAMPING"})
    void keepsTheType_whenTheProfileSignsNoContent(SigningWorkflowType workflowType) throws Exception {
        // given
        SigningProfile profile = insertProfile(workflowType, 1);
        UUID versionUuid = insertVersion(profile, 1, workflowType, null);
        try (Connection connection = dataSource.getConnection()) {

            // when
            runMigration(connection);

            // then
            assertThat(readVersionType(connection, versionUuid)).isEqualTo(workflowType.name());
            assertThat(readProfileType(connection, profile)).isEqualTo(workflowType.name());
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private SigningProfile insertProfile(SigningWorkflowType workflowType, int latestVersion) {
        SigningProfile profile = new SigningProfile();
        profile.setName("profile-" + UUID.randomUUID());
        profile.setSigningScheme(SigningScheme.MANAGED);
        profile.setWorkflowType(workflowType);
        profile.setLatestVersion(latestVersion);
        profile.setIlmNativeEnabled(true);
        return profileRepository.saveAndFlush(profile);
    }

    private UUID insertVersion(SigningProfile profile, int number, SigningWorkflowType workflowType, String family) {
        SigningProfileVersion version = new SigningProfileVersion();
        version.setSigningProfile(profile);
        version.setVersion(number);
        version.setSigningScheme(SigningScheme.MANAGED);
        version.setWorkflowType(workflowType);
        version.setSignatureFamily(family);
        return profileVersionRepository.saveAndFlush(version).getUuid();
    }

    /**
     * The enum no longer names CONTENT_SIGNING, so the entity cannot store it and the test schema's check refuses it.
     */
    private static void restoreOldType(Connection connection, SigningProfile profile) throws SQLException {
        for (String table : new String[]{"signing_profile", "signing_profile_version"}) {
            execute(connection, """
                    DO $$
                    DECLARE check_name TEXT;
                    BEGIN
                        FOR check_name IN SELECT conname FROM pg_constraint
                                WHERE conrelid = '%1$s'::regclass AND contype = 'c' LOOP
                            EXECUTE format('ALTER TABLE %1$s DROP CONSTRAINT %%I', check_name);
                        END LOOP;
                    END $$""".formatted(table));
            execute(connection, "ALTER TABLE %s ALTER COLUMN workflow_type TYPE TEXT".formatted(table));
        }
        execute(connection, "UPDATE signing_profile SET workflow_type = 'CONTENT_SIGNING' WHERE uuid = '%s'"
                .formatted(profile.getUuid()));
        execute(connection,
                "UPDATE signing_profile_version SET workflow_type = 'CONTENT_SIGNING' WHERE signing_profile_uuid = '%s'"
                        .formatted(profile.getUuid()));
    }

    private static void runMigration(Connection connection) throws Exception {
        execute(connection, new ClassPathResource(MIGRATION_RESOURCE).getContentAsString(StandardCharsets.UTF_8));
    }

    private static String readVersionType(Connection connection, UUID versionUuid) throws SQLException {
        return readText(connection,
                "SELECT workflow_type FROM signing_profile_version WHERE uuid = '%s'".formatted(versionUuid));
    }

    private static String readProfileType(Connection connection, SigningProfile profile) throws SQLException {
        return readText(connection,
                "SELECT workflow_type FROM signing_profile WHERE uuid = '%s'".formatted(profile.getUuid()));
    }

    private static String readSettingsBesidesType(Connection connection, SigningProfile profile) throws SQLException {
        return readText(connection, """
                SELECT jsonb_build_array(
                    (SELECT to_jsonb(p) - 'workflow_type' FROM signing_profile p WHERE p.uuid = '%1$s'),
                    (SELECT jsonb_agg(to_jsonb(v) - 'workflow_type' ORDER BY v.version)
                        FROM signing_profile_version v WHERE v.signing_profile_uuid = '%1$s'))
                """.formatted(profile.getUuid()));
    }

    private static String readText(Connection connection, String query) throws SQLException {
        try (Statement statement = connection.createStatement(); ResultSet resultSet = statement.executeQuery(query)) {
            resultSet.next();
            return resultSet.getString(1);
        }
    }

    private static void execute(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }
}

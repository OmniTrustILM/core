package com.otilm.core.dao.entity.signing;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class TspProfileBasicCredentialTest {

    private static final Path TABLE_MIGRATION = Path
            .of("src/main/resources/db/migration/V202606020900__tsp_profile_authentication.sql");

    /** The integration tests build the schema from the entity, so only this test sees the two names drift apart. */
    @Test
    void namesTheUsernameConstraintAsTheMigrationDoes() throws Exception {
        // given
        String migration = Files.readString(TABLE_MIGRATION);

        // when
        String constraintName = TspProfileBasicCredential.UNIQUE_USERNAME_CONSTRAINT;

        // then
        assertThat(migration)
                .contains("CONSTRAINT \"%s\" UNIQUE (\"tsp_profile_uuid\", \"username\")".formatted(constraintName));
    }
}

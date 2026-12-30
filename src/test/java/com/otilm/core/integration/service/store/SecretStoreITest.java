package com.otilm.core.integration.service.store;

import com.otilm.api.model.connector.secrets.SecretType;
import com.otilm.api.model.core.secret.SecretState;
import com.otilm.core.dao.entity.Secret;
import com.otilm.core.dao.entity.VaultProfile;
import com.otilm.core.dao.repository.SecretRepository;
import com.otilm.core.service.store.NewSecret;
import com.otilm.core.service.store.SecretStore;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.seeders.SecretSeeder;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SecretStoreITest extends BaseSpringBootTest {

    @Autowired
    private SecretStore secretStore;

    @Autowired
    private SecretRepository secretRepository;

    @Autowired
    private SecretSeeder secretSeeder;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Test
    void savesAnInactiveSecretWithItsFirstVersionAndOwner() {
        // given
        VaultProfile vaultProfile = secretSeeder.seedVaultProfile("store");
        NewSecret newSecret = buildNewSecret(vaultProfile.getUuid());

        // when
        UUID secretUuid = new TransactionTemplate(transactionManager).execute(status -> secretStore.create(newSecret));

        // then
        Secret secret = secretRepository.findWithAssociationsByUuid(secretUuid).orElseThrow();
        assertThat(secret.getName()).isEqualTo(newSecret.name());
        assertThat(secret.getType()).isEqualTo(newSecret.type());
        assertThat(secret.getState()).isEqualTo(SecretState.INACTIVE);
        assertThat(secret.getSourceVaultProfileUuid()).isEqualTo(vaultProfile.getUuid());
        assertThat(secret.getLatestVersion().getVersion()).isOne();
        assertThat(secret.getLatestVersion().getFingerprint()).isEqualTo(newSecret.fingerprint());
        assertThat(secret.getLatestVersion().getSecretUuid()).isEqualTo(secretUuid);
        assertThat(secret.getOwner().getOwnerUuid()).isEqualTo(newSecret.ownerUuid());
        assertThat(secret.getOwner().getOwnerUsername()).isEqualTo(newSecret.ownerUsername());
    }

    @Test
    void refusesToRun_whenNoTransactionIsActive() {
        // given
        NewSecret newSecret = buildNewSecret(UUID.randomUUID());

        // when
        ThrowingCallable create = () -> secretStore.create(newSecret);

        // then
        assertThatThrownBy(create).isInstanceOf(IllegalTransactionStateException.class);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static NewSecret buildNewSecret(UUID vaultProfileUuid) {
        return new NewSecret("stored-secret", SecretType.BASIC_AUTH, "fingerprint", vaultProfileUuid, UUID.randomUUID(),
                "owner");
    }
}

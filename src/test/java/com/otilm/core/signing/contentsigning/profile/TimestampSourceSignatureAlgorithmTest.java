package com.otilm.core.signing.contentsigning.profile;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.core.dao.entity.signing.SigningProfile;
import com.otilm.core.dao.entity.signing.SigningProfileVersion;
import com.otilm.core.model.signing.resolved.ResolvedStaticKeyManagedSigning;
import com.otilm.core.model.signing.scheme.StaticKeyManagedSigning;
import com.otilm.core.service.SigningProfileInternalService;
import com.otilm.core.signing.engine.error.SigningEngineException;
import com.otilm.core.signing.engine.error.SigningEngineFailure;
import com.otilm.core.signing.engine.resolver.ManagedSchemeResolver;
import com.otilm.core.signing.engine.signer.SignerFactory;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TimestampSourceSignatureAlgorithmTest {

    private static final String SOURCE_NAME = "timestamp-source";
    private static final int CHECKED_VERSION = 3;

    @Mock
    SigningProfileInternalService signingProfileService;

    @Mock
    ManagedSchemeResolver managedSchemeResolver;

    @Mock
    SignerFactory signerFactory;

    @InjectMocks
    TimestampSourceSignatureAlgorithm timestampSourceSignatureAlgorithm;

    @Test
    void returnsTheAlgorithmOfTheCheckedVersion_whenItsSchemeResolves() throws Exception {
        // given
        SigningProfileVersion checkedVersion = createSourceVersion();
        var scheme = new StaticKeyManagedSigning(UUID.randomUUID(), List.of());
        var resolved = mock(ResolvedStaticKeyManagedSigning.class);
        when(signingProfileService.managedSchemeOf(checkedVersion.getSigningProfileUuid(), CHECKED_VERSION))
                .thenReturn(scheme);
        when(managedSchemeResolver.resolve(SOURCE_NAME, scheme)).thenReturn(resolved);
        when(signerFactory.signatureAlgorithm(resolved)).thenReturn(SignatureAlgorithm.SHA256_WITH_RSA);

        // when
        Optional<SignatureAlgorithm> algorithm = timestampSourceSignatureAlgorithm.resolve(checkedVersion);

        // then
        assertThat(algorithm).contains(SignatureAlgorithm.SHA256_WITH_RSA);
    }

    @Test
    void returnsEmpty_whenTheCheckedVersionCannotBeFound() throws Exception {
        // given
        SigningProfileVersion checkedVersion = createSourceVersion();
        when(signingProfileService.managedSchemeOf(checkedVersion.getSigningProfileUuid(), CHECKED_VERSION))
                .thenThrow(new NotFoundException("Signing Profile version " + CHECKED_VERSION + " not found"));

        // when
        Optional<SignatureAlgorithm> algorithm = timestampSourceSignatureAlgorithm.resolve(checkedVersion);

        // then
        assertThat(algorithm).isEmpty();
    }

    @Test
    void returnsEmpty_whenTheSourceKeyCannotBeResolvedForSigning() throws Exception {
        // given
        SigningProfileVersion checkedVersion = createSourceVersion();
        var scheme = new StaticKeyManagedSigning(UUID.randomUUID(), List.of());
        var keyWithoutPrivateItem = new SigningEngineException(SigningEngineFailure.MISCONFIGURED,
                "the key has no private key item", "Signing key is unavailable");
        when(signingProfileService.managedSchemeOf(checkedVersion.getSigningProfileUuid(), CHECKED_VERSION))
                .thenReturn(scheme);
        when(managedSchemeResolver.resolve(SOURCE_NAME, scheme)).thenThrow(keyWithoutPrivateItem);

        // when
        Optional<SignatureAlgorithm> algorithm = timestampSourceSignatureAlgorithm.resolve(checkedVersion);

        // then
        assertThat(algorithm).isEmpty();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static SigningProfileVersion createSourceVersion() {
        SigningProfile profile = new SigningProfile();
        profile.setUuid(UUID.randomUUID());
        profile.setName(SOURCE_NAME);
        SigningProfileVersion version = new SigningProfileVersion();
        version.setSigningProfile(profile);
        version.setVersion(CHECKED_VERSION);
        return version;
    }
}

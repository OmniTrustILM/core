package com.otilm.core.signing.engine.resolver;

import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.core.signing.SigningProtocol;
import com.otilm.core.model.signing.CertificatePurposeRequirements;
import com.otilm.core.model.signing.SigningProfileModel;
import com.otilm.core.model.signing.SigningRecordPolicyModelBuilder;
import com.otilm.core.model.signing.resolved.ResolvedManagedRawSigningProfile;
import com.otilm.core.model.signing.resolved.ResolvedManagedScheme;
import com.otilm.core.model.signing.resolved.ResolvedManagedTimestampingProfile;
import com.otilm.core.model.signing.resolved.ResolvedSigningProfile;
import com.otilm.core.model.signing.scheme.StaticKeyManagedSigning;
import com.otilm.core.model.signing.workflow.ManagedContentSigningWorkflow;
import com.otilm.core.model.signing.workflow.ManagedRawSigningWorkflow;
import com.otilm.core.model.signing.workflow.ManagedTimestampingWorkflow;
import com.otilm.core.signing.engine.error.SigningEngineException;
import com.otilm.core.signing.engine.error.SigningEngineFailure;
import com.otilm.core.signing.rawsigning.resolver.StaticKeyManagedRawSigningResolver;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static com.otilm.core.util.builders.ResolvedManagedContentSigningProfileBuilder.aResolvedContentSigningProfile;
import static com.otilm.core.util.builders.ResolvedManagedRawSigningProfileBuilder.aResolvedRawSigningProfile;
import static com.otilm.core.util.builders.SigningProfileModelBuilder.aSigningProfile;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class SigningProfileResolverFactoryTest {

    @Test
    void delegatesToMatchingResolver() throws SigningEngineException {
        // given
        SigningProfileModel<?, ?> profile = anyProfile();
        ResolvedManagedTimestampingProfile expected = mock(ResolvedManagedTimestampingProfile.class);
        SigningProfileResolver resolver = mock(SigningProfileResolver.class);
        when(resolver.supports(profile)).thenReturn(true);
        when(resolver.resolve(profile)).thenReturn(expected);

        SigningProfileResolverFactory factory = new SigningProfileResolverFactory(List.of(resolver));

        // when
        ResolvedSigningProfile result = factory.resolve(profile);

        // then
        assertThat(result).isSameAs(expected);
        verify(resolver).resolve(profile);
    }

    @Test
    void throwsMisconfigured_whenNoResolverSupportsProfile() {
        // given
        SigningProfileModel<?, ?> profile = anyProfile();
        SigningProfileResolver nonMatching = mock(SigningProfileResolver.class);
        when(nonMatching.supports(profile)).thenReturn(false);
        SigningProfileResolverFactory factory = new SigningProfileResolverFactory(List.of(nonMatching));

        // when / then
        assertThatThrownBy(() -> factory.resolve(profile))
                .isInstanceOf(SigningEngineException.class)
                .satisfies(ex -> assertThat(((SigningEngineException) ex).failure())
                        .isEqualTo(SigningEngineFailure.MISCONFIGURED));
    }

    @Test
    void throwsMisconfigured_whenResolverListIsEmpty() {
        // given
        SigningProfileResolverFactory factory = new SigningProfileResolverFactory(List.of());

        // when / then
        assertThatThrownBy(() -> factory.resolve(anyProfile()))
                .isInstanceOf(SigningEngineException.class)
                .satisfies(ex -> assertThat(((SigningEngineException) ex).failure())
                        .isEqualTo(SigningEngineFailure.MISCONFIGURED));
    }

    @Test
    void delegatesToFirstMatchingResolver_whenMultipleExist() throws SigningEngineException {
        // given
        SigningProfileModel<?, ?> profile = anyProfile();
        ResolvedManagedTimestampingProfile expected = mock(ResolvedManagedTimestampingProfile.class);

        SigningProfileResolver first = mock(SigningProfileResolver.class);
        when(first.supports(profile)).thenReturn(true);
        when(first.resolve(profile)).thenReturn(expected);

        SigningProfileResolver second = mock(SigningProfileResolver.class);
        when(second.supports(profile)).thenReturn(true);

        SigningProfileResolverFactory factory = new SigningProfileResolverFactory(List.of(first, second));

        // when
        ResolvedSigningProfile result = factory.resolve(profile);

        // then — only the first matching resolver was used
        assertThat(result).isSameAs(expected);
        verify(first).resolve(profile);
    }

    @Test
    void returnsTheContentSigningProfile_whenItsResolverSupportsTheModel() throws Exception {
        // given
        SigningProfileModel<?, ?> profile = aManagedContentSigningProfileModel();
        ResolvedSigningProfile resolved = aResolvedContentSigningProfile().build();
        SigningProfileResolver resolver = mock(SigningProfileResolver.class);
        given(resolver.supports(profile)).willReturn(true);
        given(resolver.resolve(profile)).willReturn(resolved);

        // when
        ResolvedSigningProfile result = new SigningProfileResolverFactory(List.of(resolver)).resolve(profile);

        // then
        assertThat(result).isSameAs(resolved);
        assertThat(result.workflowType()).isEqualTo(SigningWorkflowType.DOCUMENT_SIGNING);
    }

    @Test
    void resolvesThroughTheRawResolver_whenModelIsRaw() throws Exception {
        // given
        SigningProfileModel<?, ?> rawModel = aSigningProfile()
                .withName("raw-profile")
                .withEnabledProtocols(List.of(SigningProtocol.ILM_NATIVE))
                .withWorkflow(new ManagedRawSigningWorkflow(null))
                .build();
        var schemeResolver = mock(ManagedSchemeResolver.class);
        ResolvedManagedScheme resolvedScheme = aResolvedRawSigningProfile().build().resolvedScheme();
        given(schemeResolver.resolve("raw-profile", rawModel.signingScheme())).willReturn(resolvedScheme);
        var rawResolver = new StaticKeyManagedRawSigningResolver(schemeResolver);
        var otherResolver = mock(SigningProfileResolver.class);

        // when
        ResolvedSigningProfile result = new SigningProfileResolverFactory(List.of(otherResolver, rawResolver))
                .resolve(rawModel);

        // then
        assertThat(result).isInstanceOf(ResolvedManagedRawSigningProfile.class);
        assertThat(result.workflowType()).isEqualTo(SigningWorkflowType.RAW_SIGNING);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static SigningProfileModel<?, ?> anyProfile() {
        ManagedTimestampingWorkflow workflow = new ManagedTimestampingWorkflow(UUID.randomUUID(), List.of(),
                Boolean.TRUE, null, "1.2.3", List.of(), List.of(), Boolean.FALSE);
        return new SigningProfileModel<>(UUID.randomUUID(), "test-profile", null, 1, true, List.of(SigningProtocol.TSP),
                UUID.randomUUID(), workflow, new StaticKeyManagedSigning(UUID.randomUUID(), List.of()),
                SigningRecordPolicyModelBuilder.notRecording().build());
    }

    private static SigningProfileModel<?, ?> aManagedContentSigningProfileModel() {
        ManagedContentSigningWorkflow workflow = new ManagedContentSigningWorkflow(SigningWorkflowType.DOCUMENT_SIGNING,
                UUID.randomUUID(), List.of(), null, null, null, CertificatePurposeRequirements.NONE, Set.of());
        return new SigningProfileModel<>(UUID.randomUUID(), "test-profile", null, 1, true, List.of(SigningProtocol.TSP),
                UUID.randomUUID(), workflow, new StaticKeyManagedSigning(UUID.randomUUID(), List.of()),
                SigningRecordPolicyModelBuilder.notRecording().build());
    }
}

package com.otilm.core.service;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.core.settings.CertificateRegistrationSettingsUpdateDto;
import com.otilm.api.model.core.settings.CertificateSettingsUpdateDto;
import com.otilm.api.model.core.settings.PlatformSettingsUpdateDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.api.model.core.settings.SigningSettingsDto;
import com.otilm.api.model.core.settings.UtilsSettingsDto;
import com.otilm.api.model.core.settings.authentication.OAuth2ApplicationSettingsDto;
import com.otilm.api.model.core.settings.authentication.OAuth2ProviderSettingsUpdateDto;
import com.otilm.core.dao.repository.SettingRepository;
import com.otilm.core.events.transaction.AfterCommitFixtures;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.service.impl.SettingServiceImpl;
import com.otilm.core.settings.SettingsCache;
import java.util.List;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SettingServiceMockedTest {

    @Mock
    private SettingRepository settingRepository;
    @Mock
    private SettingsCache settingsCache;

    private SettingServiceImpl settingService;

    @BeforeEach
    void wireSettingService() {
        settingService = new SettingServiceImpl(settingsCache, settingRepository, ObjectMapperFactory.wire());
        settingService.setAfterCommit(AfterCommitFixtures.afterCommit());
    }

    /**
     * Integration tests are single-threaded, so they stay green if the locks are removed or swapped. This pins the
     * fixed order that keeps the keys acyclic: utils, certificates, signing, all before the rows are read.
     */
    @Test
    void takesTheSectionLocksInOrderBeforeReadingTheRows_whenEverySectionIsUpdated() {
        // given
        when(settingRepository.findBySection(SettingsSection.PLATFORM)).thenReturn(List.of());
        PlatformSettingsUpdateDto everySection = createAllSectionsUpdate();

        // when
        settingService.updatePlatformSettings(everySection);

        // then
        InOrder inOrder = inOrder(settingRepository);
        inOrder.verify(settingRepository).lockUtilsWrites();
        inOrder.verify(settingRepository).lockCertificateWrites();
        inOrder.verify(settingRepository).lockSigningWrites();
        inOrder.verify(settingRepository).findBySection(SettingsSection.PLATFORM);
    }

    /** Integration tests are single-threaded, so they do not detect an unnecessary lock for an omitted section. */
    @Test
    void takesOnlyTheUtilsLock_whenTheUpdateCarriesOnlyUtils() {
        // given
        when(settingRepository.findBySection(SettingsSection.PLATFORM)).thenReturn(List.of());
        PlatformSettingsUpdateDto utilsOnly = new PlatformSettingsUpdateDto();
        utilsOnly.setUtils(new UtilsSettingsDto());

        // when
        settingService.updatePlatformSettings(utilsOnly);

        // then
        verify(settingRepository).lockUtilsWrites();
        verify(settingRepository, never()).lockCertificateWrites();
        verify(settingRepository, never()).lockSigningWrites();
    }

    @Test
    void takesOnlyTheCertificatesLock_whenTheUpdateCarriesOnlyCertificates() {
        // given
        when(settingRepository.findBySection(SettingsSection.PLATFORM)).thenReturn(List.of());
        PlatformSettingsUpdateDto certificatesOnly = createAllSectionsUpdate();
        certificatesOnly.setUtils(null);
        certificatesOnly.setSigning(null);

        // when
        settingService.updatePlatformSettings(certificatesOnly);

        // then
        verify(settingRepository).lockCertificateWrites();
        verify(settingRepository, never()).lockUtilsWrites();
        verify(settingRepository, never()).lockSigningWrites();
    }

    @Test
    void takesOnlyTheSigningLock_whenTheUpdateCarriesOnlySigning() {
        // given
        when(settingRepository.findBySection(SettingsSection.PLATFORM)).thenReturn(List.of());
        PlatformSettingsUpdateDto signingOnly = new PlatformSettingsUpdateDto();
        signingOnly.setSigning(new SigningSettingsDto());

        // when
        settingService.updatePlatformSettings(signingOnly);

        // then
        verify(settingRepository).lockSigningWrites();
        verify(settingRepository, never()).lockUtilsWrites();
        verify(settingRepository, never()).lockCertificateWrites();
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://example.com:-1/jwks", "http://example.com:+1/jwks"})
    void rejectsJwkSetUrl_whenPortIsSigned(String jwkSetUrl) {
        // given
        var providerSettings = new OAuth2ProviderSettingsUpdateDto();
        providerSettings.setJwkSetUrl(jwkSetUrl);

        // when
        ThrowingCallable update = () -> settingService
                .updateOAuth2ProviderSettings("signed-port-jwk-url", null, providerSettings);

        // then
        assertThatThrownBy(update)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("JWK Set URL is invalid: Illegal character in port number at index 19.");
    }

    @Test
    void refusesApplications_whenEnabledWithoutIssuerUrl() {
        // given
        var providerSettings = createProviderWithApplications(createApplications(true));

        // when
        ThrowingCallable update = () -> settingService
                .updateOAuth2ProviderSettings("no-issuer", null, providerSettings);

        // then
        assertThatThrownBy(update)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("Sign-in for applications requires the provider's issuer URL.");
    }

    @Test
    void refusesApplications_whenClientIdEqualsTheProvidersClientId() {
        // given
        var sharedClientId = "ilm-browser-login";
        var applications = createApplications(false);
        applications.setClientId(sharedClientId);
        var providerSettings = createProviderWithApplications(applications);
        providerSettings.setClientId(sharedClientId);

        // when
        ThrowingCallable update = () -> settingService
                .updateOAuth2ProviderSettings("same-client", null, providerSettings);

        // then
        assertThatThrownBy(update)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("The client ID for applications must differ from the provider's client ID.");
    }

    @Test
    void refusesApplications_whenScopesContainABlankEntry() {
        // given
        var applications = createApplications(false);
        applications.setScopes(List.of("openid", "  "));
        var providerSettings = createProviderWithApplications(applications);

        // when
        ThrowingCallable update = () -> settingService
                .updateOAuth2ProviderSettings("blank-scope", null, providerSettings);

        // then
        assertThatThrownBy(update)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("Scopes for applications must not contain blank entries.");
    }

    @ParameterizedTest
    @ValueSource(strings = {"ilm.example.com/api", "ftp://ilm.example.com/api", "/api", "https://", "https://a b"})
    void refusesApplications_whenResourceIsNotAnAbsoluteHttpUri(String resource) {
        // given
        var applications = createApplications(false);
        applications.setResource(resource);
        var providerSettings = createProviderWithApplications(applications);

        // when
        ThrowingCallable update = () -> settingService
                .updateOAuth2ProviderSettings("bad-resource", null, providerSettings);

        // then
        assertThatThrownBy(update)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("The resource for applications must be an absolute http or https URI.");
    }

    @Test
    void refusesApplications_whenResourceHasAFragment() {
        // given
        var applications = createApplications(false);
        applications.setResource("https://ilm.example.com/api#part");
        var providerSettings = createProviderWithApplications(applications);

        // when
        ThrowingCallable update = () -> settingService.updateOAuth2ProviderSettings("fragment", null, providerSettings);

        // then
        assertThatThrownBy(update)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("The resource for applications must not contain a fragment.");
    }

    @Test
    void refusesApplications_whenResourceCarriesCredentials() {
        // given
        var resourceWithCredentials = "https://user:secret@ilm.example.com/api";
        var applications = createApplications(false);
        applications.setResource(resourceWithCredentials);
        var providerSettings = createProviderWithApplications(applications);

        // when
        ThrowingCallable update = () -> settingService
                .updateOAuth2ProviderSettings("credentials", null, providerSettings);

        // then
        assertThatThrownBy(update)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("The resource for applications must not contain credentials.");
    }

    @ParameterizedTest
    @MethodSource("unpublishableIssuers")
    void refusesApplications_whenEnabledIssuerUrlCannotBePublished(String unpublishableIssuer) {
        // given
        var providerSettings = createProviderWithApplications(createApplications(true));
        providerSettings.setIssuerUrl(unpublishableIssuer);

        // when
        ThrowingCallable update = () -> settingService.updateOAuth2ProviderSettings("issuer", null, providerSettings);

        // then
        assertThatThrownBy(update)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining(
                        "Sign-in for applications requires an http or https issuer URL with a valid host name and without credentials, query or fragment.");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Named<String>> unpublishableIssuers() {
        return Stream
                .of(named("credentials", "https://user:secret@idp.example.com/realms/ILM"),
                        named("a host name with an underscore", "https://idp_internal.example/realm"),
                        named("not a URI", "https://idp.example.com/realm with space"),
                        named("not http or https", "ftp://idp.example.com/realm"),
                        named("a query", "https://idp.example.com/realm?tenant=a"),
                        named("a fragment", "https://idp.example.com/realm#part"));
    }

    private static OAuth2ApplicationSettingsDto createApplications(boolean enabled) {
        var applications = new OAuth2ApplicationSettingsDto();
        applications.setEnabled(enabled);
        return applications;
    }

    private static OAuth2ProviderSettingsUpdateDto createProviderWithApplications(
            OAuth2ApplicationSettingsDto applications) {
        var providerSettings = new OAuth2ProviderSettingsUpdateDto();
        providerSettings.setApplications(applications);
        return providerSettings;
    }

    private static PlatformSettingsUpdateDto createAllSectionsUpdate() {
        CertificateSettingsUpdateDto certificates = new CertificateSettingsUpdateDto();
        certificates.setRegistration(new CertificateRegistrationSettingsUpdateDto());
        PlatformSettingsUpdateDto update = new PlatformSettingsUpdateDto();
        update.setUtils(new UtilsSettingsDto());
        update.setCertificates(certificates);
        update.setSigning(new SigningSettingsDto());
        return update;
    }
}

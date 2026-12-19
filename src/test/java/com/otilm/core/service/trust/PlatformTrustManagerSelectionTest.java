package com.otilm.core.service.trust;

import com.otilm.core.config.TrustedCertificatesConfig;
import com.otilm.core.provisioning.TrustedCertificateProvisioningApiClient;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.boot.test.context.assertj.AssertableApplicationContext;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Every Spring test runs with platform trust managed, so only this test boots the default deployment's choice.
 */
@ExtendWith(MockitoExtension.class)
class PlatformTrustManagerSelectionTest {

    private static final String SWITCH = "provisioning.trusted-certificates.enabled";

    @Mock
    private TrustedCertificatesConfig trustedCertificatesConfig;

    @Mock
    private TrustedCertificateProvisioningApiClient provisioningClient;

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withBean(TrustedCertificatesConfig.class, () -> trustedCertificatesConfig)
            .withBean(TrustedCertificateProvisioningApiClient.class, () -> provisioningClient)
            .withUserConfiguration(DeploymentBundlePlatformTrust.class, ProvisioningPlatformTrust.class);

    @Test
    void selectsTheDeploymentBundle_whenTheSwitchIsAbsent() {
        // given — no platform trust switch is set

        // when
        runner.run(context -> {
            // then
            assertOnlyManagerIs(context, DeploymentBundlePlatformTrust.class);
        });
    }

    @Test
    void selectsTheDeploymentBundle_whenTheSwitchIsOff() {
        // given
        var switchOff = SWITCH + "=false";

        // when
        runner.withPropertyValues(switchOff).run(context -> {
            // then
            assertOnlyManagerIs(context, DeploymentBundlePlatformTrust.class);
        });
    }

    @Test
    void selectsProvisioning_whenTheSwitchIsOn() {
        // given
        var switchOn = SWITCH + "=true";

        // when
        runner.withPropertyValues(switchOn).run(context -> {
            // then
            assertOnlyManagerIs(context, ProvisioningPlatformTrust.class);
        });
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static void assertOnlyManagerIs(AssertableApplicationContext context,
            Class<? extends PlatformTrustManager> expected) {
        assertThat(context).hasSingleBean(PlatformTrustManager.class);
        assertThat(context.getBean(PlatformTrustManager.class)).isInstanceOf(expected);
    }
}

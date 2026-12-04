package com.otilm.core.service.trust;

import javax.security.auth.x500.X500Principal;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PlatformTrustEntryTest {

    @Test
    void namesTheCommonName_whenItSharesAnRdnWithAnotherAttribute() {
        // given — DER sorts the shorter organisation ahead of the common name inside the RDN
        X500Principal multiValued = new X500Principal("O=y+CN=Example Root CA");

        // when
        String name = PlatformTrustEntry.provisioningName(multiValued);

        // then
        assertThat(name).isEqualTo("Example Root CA");
    }

    @Test
    void namesTheFullName_whenTheNameCarriesNoCommonName() {
        // given
        X500Principal withoutCommonName = new X500Principal("O=Example Org,C=CZ");

        // when
        String name = PlatformTrustEntry.provisioningName(withoutCommonName);

        // then
        assertThat(name).isEqualTo("O=Example Org,C=CZ");
    }
}

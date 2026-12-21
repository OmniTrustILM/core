package com.otilm.core.integration.api.web;

import com.jayway.jsonpath.JsonPath;
import com.otilm.core.dao.entity.VaultProfile;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.seeders.SecretSeeder;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

@AutoConfigureMockMvc
class VaultProfileDetailHttpITest extends BaseSpringBootTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private SecretSeeder secretSeeder;

    @Test
    void returnsEmptyAttributes_whenTheVaultHasNoConnector() throws Exception {
        // given
        VaultProfile profileOnVaultWithoutConnector = secretSeeder.seedVaultProfile("without-connector");

        // when
        MockHttpServletResponse detail = mockMvc
                .perform(get("/v1/vaults/{vaultUuid}/vaultProfiles/{vaultProfileUuid}",
                        profileOnVaultWithoutConnector.getVaultInstanceUuid(),
                        profileOnVaultWithoutConnector.getUuid()))
                .andReturn()
                .getResponse();

        // then
        List<Object> attributes = JsonPath.read(detail.getContentAsString(), "$.attributes");
        assertThat(detail.getStatus()).isEqualTo(HttpStatus.OK.value());
        assertThat(attributes).isEmpty();
    }
}

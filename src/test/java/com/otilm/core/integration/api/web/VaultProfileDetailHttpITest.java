package com.otilm.core.integration.api.web;

import com.otilm.core.dao.entity.VaultProfile;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.seeders.SecretSeeder;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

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
        ResultActions detail = mockMvc
                .perform(get("/v1/vaults/{vaultUuid}/vaultProfiles/{vaultProfileUuid}",
                        profileOnVaultWithoutConnector.getVaultInstanceUuid(),
                        profileOnVaultWithoutConnector.getUuid()));

        // then
        detail.andExpectAll(status().isOk(), jsonPath("$.attributes").isArray(), jsonPath("$.attributes").isEmpty());
    }
}

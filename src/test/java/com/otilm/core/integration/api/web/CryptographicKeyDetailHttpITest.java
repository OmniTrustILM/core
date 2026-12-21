package com.otilm.core.integration.api.web;

import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.seeders.CryptographicKeySeeder;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import static com.otilm.core.util.seeders.CryptographicKeySeeder.KeyItemSpec.verifyingPublicKey;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class CryptographicKeyDetailHttpITest extends BaseSpringBootTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private CryptographicKeySeeder keySeeder;

    @Test
    void returnsEmptyAttributes_whenTheKeyHasNoToken() throws Exception {
        // given
        CryptographicKey keyWithoutToken = keySeeder
                .seedKey("key-without-token", null, null, verifyingPublicKey(KeyAlgorithm.RSA));

        // when
        ResultActions detail = mockMvc.perform(get("/v1/keys/{uuid}", keyWithoutToken.getUuid()));

        // then
        detail.andExpectAll(status().isOk(), jsonPath("$.attributes").isArray(), jsonPath("$.attributes").isEmpty());
    }
}

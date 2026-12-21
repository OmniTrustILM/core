package com.otilm.core.integration.api.web;

import com.jayway.jsonpath.JsonPath;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.seeders.CryptographicKeySeeder;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;

import static com.otilm.core.util.seeders.CryptographicKeySeeder.KeyItemSpec.verifyingPublicKey;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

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
        MockHttpServletResponse detail = mockMvc
                .perform(get("/v1/keys/{uuid}", keyWithoutToken.getUuid()))
                .andReturn()
                .getResponse();

        // then
        List<Object> attributes = JsonPath.read(detail.getContentAsString(), "$.attributes");
        assertThat(detail.getStatus()).isEqualTo(HttpStatus.OK.value());
        assertThat(attributes).isEmpty();
    }
}

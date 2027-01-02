package com.otilm.core.integration.api.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.util.BaseSpringBootTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

@AutoConfigureMockMvc
class CertificateUuidPathHttpITest extends BaseSpringBootTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void namesOnlyThePathVariable_whenCertificateUuidIsMalformed() throws Exception {
        // given
        var malformedUuid = "not-a-uuid";

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get("/v1/certificates/{uuid}", malformedUuid))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
        JsonNode body = ObjectMapperFactory.storage().readTree(response.getContentAsString());
        assertThat(body.path("message").textValue()).isEqualTo("Invalid value for parameter 'uuid'.");
    }
}

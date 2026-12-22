package com.otilm.core.integration.api.web;

import com.otilm.core.util.BaseSpringBootTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class CertificateUuidPathHttpITest extends BaseSpringBootTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void namesOnlyThePathVariable_whenCertificateUuidIsMalformed() throws Exception {
        // given
        var malformedUuid = "not-a-uuid";

        // when
        ResultActions response = mockMvc.perform(get("/v1/certificates/{uuid}", malformedUuid));

        // then
        response
                .andExpectAll(status().isBadRequest(),
                        jsonPath("$.message").value("Invalid value for parameter 'uuid'."));
    }
}

package com.otilm.core.api.acme;

import com.otilm.api.model.core.acme.Problem;
import com.otilm.core.api.AcmeUnreadableBodyAdvice;
import com.otilm.core.service.acme.AcmeExternalService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@ExtendWith(MockitoExtension.class)
class AcmeUnreadableBodyTest {

    private static final String AUTHORIZATION_PATH = "/v1/protocols/acme/profile/authz/abc123";

    @Mock
    private AcmeExternalService acmeService;

    private MockMvc mockMvc;

    @BeforeEach
    void buildController() {
        AcmeControllerImpl controller = new AcmeControllerImpl();
        controller.setAcmeService(acmeService);
        mockMvc = MockMvcBuilders
                .standaloneSetup(controller)
                .setControllerAdvice(new AcmeUnreadableBodyAdvice())
                .build();
    }

    @Test
    void answersMalformed_whenTheRequestHasNoBody() throws Exception {
        // given — a POST to an endpoint that requires a body, sent without one

        // when
        ResultActions response = mockMvc.perform(post(AUTHORIZATION_PATH).contentType("application/jose+json"));

        // then
        response.andExpect(status().isBadRequest()).andExpect(jsonPath("$.type").value(Problem.MALFORMED.getType()));
        verifyNoInteractions(acmeService);
    }
}

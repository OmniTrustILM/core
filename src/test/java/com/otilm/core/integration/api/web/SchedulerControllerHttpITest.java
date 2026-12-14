package com.otilm.core.integration.api.web;

import com.jayway.jsonpath.JsonPath;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

@AutoConfigureMockMvc
class SchedulerControllerHttpITest extends BaseSpringBootTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void answersNotFound_whenReadingTheHistoryOfAJobThatDoesNotExist() throws Exception {
        // given
        var unknownJobUuid = UUID.randomUUID().toString();

        // when
        MockHttpServletResponse response = mockMvc
                .perform(get("/v1/scheduler/jobs/{uuid}/history", unknownJobUuid))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.NOT_FOUND.value());
        assertThat(messageOf(response))
                .isEqualTo("Object of type 'ScheduledJob' identified by " + unknownJobUuid + " is not found.");
    }

    @Test
    void answersNotFound_whenDeletingAJobThatDoesNotExist() throws Exception {
        // given
        var unknownJobUuid = UUID.randomUUID().toString();

        // when
        MockHttpServletResponse response = mockMvc
                .perform(delete("/v1/scheduler/jobs/{uuid}", unknownJobUuid))
                .andReturn()
                .getResponse();

        // then
        assertThat(response.getStatus()).isEqualTo(HttpStatus.NOT_FOUND.value());
        assertThat(messageOf(response))
                .isEqualTo("Object of type 'ScheduledJob' identified by " + unknownJobUuid + " is not found.");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static String messageOf(MockHttpServletResponse response) throws Exception {
        return JsonPath.read(response.getContentAsString(), "$.message");
    }
}

package com.otilm.core.integration.api.web;

import com.otilm.core.util.BaseSpringBootTest;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class SchedulerControllerHttpITest extends BaseSpringBootTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void answersNotFound_whenReadingTheHistoryOfAJobThatDoesNotExist() throws Exception {
        // given
        var unknownJobUuid = UUID.randomUUID().toString();

        // when
        ResultActions response = mockMvc.perform(get("/v1/scheduler/jobs/{uuid}/history", unknownJobUuid));

        // then
        response
                .andExpectAll(status().isNotFound(), jsonPath("$.message")
                        .value("Object of type 'ScheduledJob' identified by " + unknownJobUuid + " is not found."));
    }

    @Test
    void answersNotFound_whenDeletingAJobThatDoesNotExist() throws Exception {
        // given
        var unknownJobUuid = UUID.randomUUID().toString();

        // when
        ResultActions response = mockMvc.perform(delete("/v1/scheduler/jobs/{uuid}", unknownJobUuid));

        // then
        response
                .andExpectAll(status().isNotFound(), jsonPath("$.message")
                        .value("Object of type 'ScheduledJob' identified by " + unknownJobUuid + " is not found."));
    }
}

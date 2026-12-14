package com.otilm.core.integration.api.web;

import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import com.otilm.core.dao.entity.ScheduledJob;
import com.otilm.core.dao.repository.DiscoveryRepository;
import com.otilm.core.dao.repository.ScheduledJobsRepository;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.WireMockPorts;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * A scheduled job's cron expression is required on update and on scheduling a discovery: a missing one is refused with
 * 422 before the scheduler is asked, rather than reaching Quartz and coming back as a 500.
 */
@AutoConfigureMockMvc
class SchedulerCronExpressionHttpITest extends BaseSpringBootTest {

    private static final String ORIGINAL_CRON = "0 0 * * * ?";

    private static final String MISSING_CRON = "cronExpression must not be blank";

    @RegisterExtension
    static WireMockExtension schedulerMock = WireMockExtension
            .newInstance()
            .options(wireMockConfig().port(WireMockPorts.SCHEDULER))
            .build();

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ScheduledJobsRepository scheduledJobsRepository;

    @Autowired
    private DiscoveryRepository discoveryRepository;

    private ScheduledJob job;

    @BeforeEach
    void seedJob() {
        job = new ScheduledJob();
        job.setJobName("cron-validation-job");
        job.setCronExpression(ORIGINAL_CRON);
        job.setJobClassName("com.otilm.core.tasks.DiscoveryCertificateTask");
        job.setEnabled(true);
        job.setOneTime(false);
        job.setSystem(false);
        job = scheduledJobsRepository.save(job);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{}",
            "{\"cronExpression\": null}",
            "{\"cronExpression\": \"\"}",
            "{\"cronExpression\": \"   \"}"})
    void updateWithoutACronExpressionIsRefusedAndLeavesTheJobAlone(String body) throws Exception {
        mockMvc
                .perform(put("/v1/scheduler/jobs/{uuid}", job.getUuid()).contentType("application/json").content(body))
                .andExpectAll(status().isUnprocessableContent(), jsonPath("$.length()").value(1),
                        jsonPath("$[0]").value(MISSING_CRON));

        assertThat(schedulerMock.getAllServeEvents()).isEmpty();
        assertThat(scheduledJobsRepository.findByJobName(job.getJobName()))
                .hasValueSatisfying(stored -> assertThat(stored.getCronExpression()).isEqualTo(ORIGINAL_CRON));
    }

    @Test
    void updateWithACronExpressionReachesTheScheduler() throws Exception {
        schedulerMock.stubFor(WireMock.any(WireMock.urlPathEqualTo("/v1/scheduler/update")).willReturn(WireMock.ok()));
        final String updatedCron = "0 0/30 * * * ?";

        mockMvc
                .perform(put("/v1/scheduler/jobs/{uuid}", job.getUuid())
                        .contentType("application/json")
                        .content("{\"cronExpression\": \"" + updatedCron + "\"}"))
                .andExpectAll(status().isOk(), jsonPath("$.cronExpression").value(updatedCron));

        schedulerMock.verify(1, WireMock.anyRequestedFor(WireMock.urlPathEqualTo("/v1/scheduler/update")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "\"cronExpression\": null, ", "\"cronExpression\": \"\", "})
    void scheduleDiscoveryWithoutACronExpressionIsRefusedAndCreatesNothing(String cronField) throws Exception {
        scheduledJobsRepository.deleteAll();
        final String body = "{" + cronField + "\"jobName\": \"nightly\", \"oneTime\": false, \"request\": {"
                + "\"name\": \"nightly-scan\", \"connectorUuid\": \"c2f685d4-6a3e-11ec-90d6-0242ac120003\", "
                + "\"kind\": \"IP-HostName\"}}";

        mockMvc
                .perform(post("/v1/discoveries/schedule").contentType("application/json").content(body))
                .andExpectAll(status().isUnprocessableContent(), jsonPath("$.length()").value(1),
                        jsonPath("$[0]").value(MISSING_CRON));

        assertThat(schedulerMock.getAllServeEvents()).isEmpty();
        assertThat(scheduledJobsRepository.count()).isZero();
        assertThat(discoveryRepository.count()).isZero();
    }
}

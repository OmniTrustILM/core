package com.otilm.core.integration.api.web;

import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import com.jayway.jsonpath.JsonPath;
import com.otilm.core.dao.entity.ScheduledJob;
import com.otilm.core.dao.repository.DiscoveryRepository;
import com.otilm.core.dao.repository.ScheduledJobsRepository;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.WireMockPorts;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;

import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Named.named;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

/**
 * A scheduled job's cron expression is required on update and on scheduling a discovery: a missing one is refused with
 * 422 before the scheduler is asked, rather than reaching Quartz and coming back as a 500.
 */
@AutoConfigureMockMvc
class SchedulerCronExpressionHttpITest extends BaseSpringBootTest {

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

    // ── UpdateScheduledJob ────────────────────────────────────────────────────

    @Nested
    class UpdateScheduledJob {

        private static final String ORIGINAL_CRON = "0 0 * * * ?";

        private ScheduledJob job;

        @BeforeEach
        void createUserJob() {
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
        @MethodSource("bodiesWithoutCron")
        void rejectsWithUnprocessableContent_whenCronExpressionIsMissing(String bodyWithoutCron) throws Exception {
            // given — the user job created with ORIGINAL_CRON

            // when
            MockHttpServletResponse response = mockMvc
                    .perform(put("/v1/scheduler/jobs/{uuid}", job.getUuid())
                            .contentType("application/json")
                            .content(bodyWithoutCron))
                    .andReturn()
                    .getResponse();

            // then
            assertThat(response.getStatus()).isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT.value());
            assertThat(readErrors(response)).containsExactly(MISSING_CRON);
            assertThat(schedulerMock.getAllServeEvents()).isEmpty();
            assertThat(scheduledJobsRepository.findByJobName(job.getJobName()))
                    .hasValueSatisfying(stored -> assertThat(stored.getCronExpression()).isEqualTo(ORIGINAL_CRON));
        }

        @Test
        void updatesTheCron_whenCronExpressionIsGiven() throws Exception {
            // given
            var updatedCron = "0 0/30 * * * ?";
            schedulerMock
                    .stubFor(WireMock.any(WireMock.urlPathEqualTo("/v1/scheduler/update")).willReturn(WireMock.ok()));
            schedulerMock
                    .stubFor(WireMock
                            .get(WireMock.urlPathEqualTo("/v1/scheduler/list"))
                            .willReturn(WireMock.okJson("{\"schedulerStatus\":\"OK\",\"schedulerJobList\":[]}")));

            // when
            MockHttpServletResponse response = mockMvc
                    .perform(put("/v1/scheduler/jobs/{uuid}", job.getUuid())
                            .contentType("application/json")
                            .content("{\"cronExpression\": \"" + updatedCron + "\"}"))
                    .andReturn()
                    .getResponse();

            // then
            assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
            assertThat(readCron(response)).isEqualTo(updatedCron);
            assertThat(schedulerMock.findAll(WireMock.anyRequestedFor(WireMock.urlPathEqualTo("/v1/scheduler/update"))))
                    .hasSize(1);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static Stream<Arguments> bodiesWithoutCron() {
            return Stream
                    .of(arguments(named("cron omitted", "{}")),
                            arguments(named("cron null", "{\"cronExpression\": null}")),
                            arguments(named("cron empty", "{\"cronExpression\": \"\"}")),
                            arguments(named("cron blank", "{\"cronExpression\": \"   \"}")));
        }

        private static String readCron(MockHttpServletResponse response) throws Exception {
            return JsonPath.read(response.getContentAsString(), "$.cronExpression");
        }
    }

    // ── ScheduleDiscovery ─────────────────────────────────────────────────────

    @Nested
    class ScheduleDiscovery {

        @ParameterizedTest
        @MethodSource("cronFieldsWithoutCron")
        void rejectsWithUnprocessableContent_whenCronExpressionIsMissing(String cronFieldWithoutCron) throws Exception {
            // given
            var body = "{" + cronFieldWithoutCron + "\"jobName\": \"nightly\", \"oneTime\": false, \"request\": {"
                    + "\"name\": \"nightly-scan\", \"connectorUuid\": \"c2f685d4-6a3e-11ec-90d6-0242ac120003\", "
                    + "\"kind\": \"IP-HostName\"}}";

            // when
            MockHttpServletResponse response = mockMvc
                    .perform(post("/v1/discoveries/schedule").contentType("application/json").content(body))
                    .andReturn()
                    .getResponse();

            // then
            assertThat(response.getStatus()).isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT.value());
            assertThat(readErrors(response)).containsExactly(MISSING_CRON);
            assertThat(schedulerMock.getAllServeEvents()).isEmpty();
            assertThat(scheduledJobsRepository.count()).isZero();
            assertThat(discoveryRepository.count()).isZero();
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static Stream<Arguments> cronFieldsWithoutCron() {
            return Stream
                    .of(arguments(named("cron omitted", "")),
                            arguments(named("cron null", "\"cronExpression\": null, ")),
                            arguments(named("cron empty", "\"cronExpression\": \"\", ")));
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static List<String> readErrors(MockHttpServletResponse response) throws Exception {
        return JsonPath.read(response.getContentAsString(), "$");
    }
}

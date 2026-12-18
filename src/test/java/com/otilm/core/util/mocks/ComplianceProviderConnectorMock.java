package com.otilm.core.util.mocks;

import com.github.tomakehurst.wiremock.client.WireMock;
import com.otilm.core.util.LoopbackWireMock;
import java.util.List;
import java.util.UUID;

/** Serves the compliance provider endpoints used by the compliance service tests. */
public final class ComplianceProviderConnectorMock extends BaseConnectorMock {

    ComplianceProviderConnectorMock() {
        WireMock.configureFor(LoopbackWireMock.HOST, server.port());
    }

    /**
     * Supplies metadata for {@code ComplianceProfileRuleHandler.getComplianceProviderRulesBatch} and answers
     * {@code ComplianceCheckProviderContext.executeComplianceCheck} for v1 and v2. Only 2048 passes, while 4096 and
     * 8192 fail. Other lengths have no stub.
     */
    public ComplianceProviderConnectorMock stubKeyLengthRule(String kind, boolean v1, UUID ruleUuid) {
        String path = (v1 ? "/v1" : "/v2") + "/complianceProvider/" + kind;
        String rule = """
                {"uuid":"%s","name":"cus_key_length",%s,
                 "attributes":[{"version":2,"uuid":"7ed00886-e706-11ec-8fea-0242ac120002","name":"length",
                   "type":"data","contentType":"integer","properties":{"label":"Length","required":true}}]}
                """
                .formatted(ruleUuid,
                        v1 ? "\"certificateType\":\"X.509\"" : "\"resource\":\"certificates\",\"type\":\"X.509\"");
        var rules = WireMock.urlPathEqualTo(path + "/rules");
        server
                .stubFor((v1 ? WireMock.get(rules) : WireMock.post(rules))
                        .willReturn(
                                WireMock.okJson(v1 ? "[" + rule + "]" : "{\"rules\":[" + rule + "],\"groups\":[]}")));
        String endpoint = path + "/compliance";
        for (int length : List.of(2048, 4096, 8192)) {
            String status = length == 2048 ? "ok" : "nok";
            server
                    .stubFor(WireMock
                            .post(WireMock.urlPathEqualTo(endpoint))
                            .withRequestBody(WireMock
                                    .matchingJsonPath("$.rules[0].attributes[0].content[0].data",
                                            WireMock.equalTo(Integer.toString(length))))
                            .willReturn(WireMock.okJson("""
                                    {"status":"%s","rules":[{"uuid":"%s","name":"cus_key_length","status":"%s"}]}
                                    """.formatted(status, ruleUuid, status))));
        }
        return this;
    }

    /** Returns the given HTTP status and body to {@code ComplianceCheckProviderContext.executeComplianceCheck}. */
    public ComplianceProviderConnectorMock stubCheckResponse(String endpoint, int status, String body) {
        server
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo(endpoint))
                        .willReturn(WireMock.okJson(body).withStatus(status)));
        return this;
    }
}

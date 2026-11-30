package com.otilm.core.messaging.jms.configuration;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Builds the Qpid connection URL for Azure Service Bus.
 * <p>
 * Service Bus closes a connection when the access token it was opened with expires, and Qpid JMS cannot renew the token
 * on an open connection. Connecting through Qpid failover reconnects with a new token without failing listeners or
 * producers. Qpid's failover defaults are unlimited reconnects and sends that wait forever, so this adds bounds for
 * every option the configured URL does not set; a value the URL sets, including {@code -1}, stays.
 */
final class ServiceBusBrokerUrl {

    private static final String FAILOVER_SCHEME = "failover:";

    /**
     * About two minutes of reconnecting with Qpid's back-off. After that the connection fails, and the listener
     * containers and the producer pool recover it on their own schedule.
     */
    private static final Map<String, String> DEFAULT_OPTIONS = defaultOptions();

    private ServiceBusBrokerUrl() {
    }

    static String resolve(String brokerUrl) {
        String nestedUrls;
        List<String> options = new ArrayList<>();
        boolean failover = brokerUrl.regionMatches(true, 0, FAILOVER_SCHEME, 0, FAILOVER_SCHEME.length());
        String afterScheme = failover ? brokerUrl.substring(FAILOVER_SCHEME.length()) : brokerUrl;
        if (failover && afterScheme.startsWith("(")) {
            int nestedEnd = brokerUrl.lastIndexOf(')');
            nestedUrls = brokerUrl.substring(0, nestedEnd + 1);
            options.addAll(queryOptions(brokerUrl.substring(nestedEnd + 1)));
        } else {
            // Without parentheses, Qpid reads the whole remainder as the one nested URL, options included
            nestedUrls = wrapMovingConnectionOptions(afterScheme, options);
        }
        DEFAULT_OPTIONS.forEach((name, value) -> {
            if (options.stream().noneMatch(option -> option.startsWith(name + "="))) {
                options.add(name + "=" + value);
            }
        });
        return nestedUrls + "?" + String.join("&", options);
    }

    /**
     * Qpid applies {@code jms.*} and {@code failover.*} options only from the failover URL itself, so they move out of
     * the configured URL; transport options stay with it.
     */
    private static String wrapMovingConnectionOptions(String brokerUrl, List<String> connectionOptions) {
        int queryStart = brokerUrl.indexOf('?');
        if (queryStart < 0) {
            return FAILOVER_SCHEME + "(" + brokerUrl + ")";
        }
        List<String> transportOptions = new ArrayList<>();
        for (String option : queryOptions(brokerUrl.substring(queryStart))) {
            if (option.startsWith("jms.") || option.startsWith("failover.")) {
                connectionOptions.add(option);
            } else {
                transportOptions.add(option);
            }
        }
        String address = brokerUrl.substring(0, queryStart);
        String nestedUrl = transportOptions.isEmpty() ? address : address + "?" + String.join("&", transportOptions);
        return FAILOVER_SCHEME + "(" + nestedUrl + ")";
    }

    private static List<String> queryOptions(String query) {
        String withoutMark = query.startsWith("?") ? query.substring(1) : query;
        return Arrays.stream(withoutMark.split("&")).filter(option -> !option.isBlank()).toList();
    }

    private static Map<String, String> defaultOptions() {
        Map<String, String> options = new LinkedHashMap<>();
        options.put("failover.maxReconnectAttempts", "20");
        options.put("failover.maxReconnectDelay", "10000");
        options.put("jms.sendTimeout", "15000");
        options.put("jms.requestTimeout", "15000");
        return options;
    }
}

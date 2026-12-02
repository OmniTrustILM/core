package com.otilm.core.messaging.jms.configuration;

import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.apache.qpid.jms.util.PropertyUtil;
import org.apache.qpid.jms.util.URISupport;

/**
 * Wraps a broker URL in Qpid failover with bounded reconnects and send and request time-outs.
 * <p>
 * Failover lets a connection that the broker closes on its own reconnect without failing listeners or producers. Azure
 * Service Bus does that when the access token a connection was opened with expires, because Qpid JMS cannot renew the
 * token on an open connection. Qpid's failover defaults are unlimited reconnects and sends that wait forever, so this
 * adds bounds for every option the configured URL does not set; a value the URL sets, including {@code -1}, stays.
 */
final class FailoverBrokerUrl {

    private static final String FAILOVER_SCHEME = "failover:";

    /**
     * About two minutes of reconnecting with Qpid's back-off. After that the connection fails, and the listener
     * containers and the producer pool recover it on their own schedule. A connection that has never connected fails
     * after one attempt, so neither start-up nor a send that opens a new pooled connection waits out the reconnects.
     */
    private static final Map<String, String> DEFAULT_OPTIONS = defaultOptions();

    private FailoverBrokerUrl() {
    }

    static String resolve(String brokerUrl) {
        String nestedUrls;
        List<String> options = new ArrayList<>();
        boolean failover = brokerUrl.regionMatches(true, 0, FAILOVER_SCHEME, 0, FAILOVER_SCHEME.length());
        // Qpid ignores slashes after the failover scheme
        String afterScheme = failover
                ? PropertyUtil.stripPrefix(brokerUrl.substring(FAILOVER_SCHEME.length()), "//")
                : brokerUrl;
        if (failover && afterScheme.startsWith("(")) {
            int nestedEnd = closingParenthesis(afterScheme, 0);
            nestedUrls = FAILOVER_SCHEME + afterScheme.substring(0, nestedEnd + 1);
            options.addAll(queryOptions(afterScheme.substring(nestedEnd + 1)));
        } else if (failover) {
            // Without parentheses, Qpid reads the whole remainder as the one nested URL, options included
            nestedUrls = wrapMovingConnectionOptions(afterScheme, options);
        } else {
            // A plain URL is one broker, but failover splits brokers on commas and groups them in parentheses; Qpid
            // decodes the escaped characters in option values
            String escaped = brokerUrl.replace(",", "%2C").replace("(", "%28").replace(")", "%29");
            nestedUrls = wrapMovingConnectionOptions(escaped, options);
        }
        DEFAULT_OPTIONS.forEach((name, value) -> {
            if (options.stream().noneMatch(option -> option.startsWith(name + "="))) {
                options.add(name + "=" + value);
            }
        });
        return nestedUrls + "?" + String.join("&", options);
    }

    /**
     * Matches the parenthesis the way Qpid parses a failover URL, so a parenthesis inside an option value is not taken
     * for the end of the nested URLs.
     */
    private static int closingParenthesis(String brokerUrl, int openingParenthesis) {
        try {
            return URISupport.indexOfParenthesisMatch(brokerUrl, openingParenthesis);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("The failover broker URL has no closing parenthesis for its nested URLs",
                    e);
        }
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
        options.put("failover.startupMaxReconnectAttempts", "1");
        options.put("failover.maxReconnectDelay", "10000");
        options.put("jms.sendTimeout", "15000");
        options.put("jms.requestTimeout", "15000");
        return options;
    }
}

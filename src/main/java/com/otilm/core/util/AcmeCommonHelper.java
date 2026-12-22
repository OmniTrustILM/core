package com.otilm.core.util;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.Calendar;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Class contains the common operations and helper functions to process the acme request
 */
public class AcmeCommonHelper {

    /** The timestamp format the ACME wire objects carry, in UTC. */
    private static final DateTimeFormatter WIRE_TIMESTAMP_FORMAT = DateTimeFormatter
            .ofPattern("yyyy-MM-dd'T'HH:mm:ss.SS'Z'")
            .withZone(ZoneId.of("UTC"));

    /**
     * The range a timestamp may name: from the Unix epoch, well clear of the Julian dates a {@link Date} is written as
     * before 1582, to the end of 9999, the last year RFC 3339 can write.
     */
    private static final Instant EARLIEST_TIMESTAMP = Instant.EPOCH;
    private static final Instant LATEST_TIMESTAMP = Instant.parse("9999-12-31T23:59:59.999999999Z");

    /**
     * The RFC 3339 date-time syntax, which {@link Instant#parse} reads more leniently: it also takes hour 24, a decimal
     * point without digits and an offset with seconds.
     */
    private static final Pattern RFC_3339_DATE_TIME = Pattern
            .compile("\\d{4}-\\d{2}-\\d{2}[Tt]([01]\\d|2[0-3]):\\d{2}:\\d{2}(\\.\\d+)?([Zz]|[+-]\\d{2}:\\d{2})");

    public static String keyAuthorizationGenerator(String token, String publicKey) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(publicKey.getBytes(StandardCharsets.UTF_8));
        return token + "." + Base64.getEncoder().encodeToString(hash).replace("=", "");
    }

    public static String createKeyAuthorization(String token, PublicKey publicKey) throws IllegalArgumentException {
        try {
            return token + "." + getJwkFromPublicKey(publicKey).computeThumbprint("SHA-256").toString();
        } catch (JOSEException var3) {
            throw new IllegalArgumentException(var3);
        }
    }

    public static JWK getJwkFromPublicKey(PublicKey publicKey) throws IllegalArgumentException {
        if (publicKey instanceof ECPublicKey key) {
            return (new ECKey.Builder(Curve.P_256, key)).build();
        } else if (publicKey instanceof RSAPublicKey key) {
            return (new com.nimbusds.jose.jwk.RSAKey.Builder(key)).build();
        } else {
            throw new IllegalArgumentException("Unsupported public key type.");
        }
    }

    public static String getStringFromDate(Date date) {
        if (date == null) {
            return null;
        }
        return WIRE_TIMESTAMP_FORMAT.format(date.toInstant());
    }

    /**
     * The same wire format as {@link #getStringFromDate(Date)}, for a value already held as a {@code java.time}
     * instant.
     */
    public static String getStringFromDate(OffsetDateTime dateTime) {
        if (dateTime == null) {
            return null;
        }
        return WIRE_TIMESTAMP_FORMAT.format(dateTime.toInstant());
    }

    /**
     * The instant an RFC 3339 timestamp names, or null for none. {@link Instant#parse} reads it once its syntax is
     * checked: a leap second is the last second of its day, and a fraction finer than nanoseconds or an offset beyond
     * ±18:00, which no time zone uses, is not supported.
     *
     * @throws DateTimeException when the text is not a supported timestamp, or names an instant before 1970 or after
     * 9999
     */
    public static Date getDateFromString(String date) {
        if (date == null) {
            return null;
        }
        if (!RFC_3339_DATE_TIME.matcher(date).matches()) {
            throw new DateTimeException("The text is not an RFC 3339 timestamp");
        }
        Instant instant = Instant.parse(date);
        if (instant.isBefore(EARLIEST_TIMESTAMP) || instant.isAfter(LATEST_TIMESTAMP)) {
            throw new DateTimeException("The timestamp names an instant outside the supported range");
        }
        return Date.from(instant);
    }

    public static Date addSeconds(Date date, int seconds) {
        Calendar calendar = Calendar.getInstance();
        calendar.setTime(date);
        calendar.add(Calendar.SECOND, seconds);
        return calendar.getTime();
    }

    private Map<String, Object> generateJWK(PublicKey publicKey) {
        RSAPublicKey rsa = (RSAPublicKey) publicKey;
        Map<String, Object> values = new HashMap<>();
        values.put("kty", rsa.getAlgorithm()); // getAlgorithm() returns kty not algorithm
        values.put("n", Base64.getUrlEncoder().encodeToString(rsa.getModulus().toByteArray()));
        values.put("e", Base64.getUrlEncoder().encodeToString(rsa.getPublicExponent().toByteArray()));
        return values;
    }
}

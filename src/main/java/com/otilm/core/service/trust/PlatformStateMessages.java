package com.otilm.core.service.trust;

/**
 * The text Core shows for a platform state. Provisioning's own error text never reaches the API, so every failed state
 * carries a fixed message.
 */
public final class PlatformStateMessages {

    public static final String DEPLOYMENT_FAILED = "The platform deployment failed";
    public static final String REMOVAL_FAILED = "The platform removal failed";
    public static final String REMOVED_ON_PLATFORM = "Removed on the platform";
    public static final String UNREACHABLE = "The platform could not be reached";

    private PlatformStateMessages() {
    }

    /** The message stored with the state a platform record reports. */
    public static String observed(PlatformRecord platformRecord) {
        return switch (platformRecord.state()) {
            case FAILED -> DEPLOYMENT_FAILED;
            case REMOVAL_FAILED -> REMOVAL_FAILED;
            default -> platformRecord.message();
        };
    }
}

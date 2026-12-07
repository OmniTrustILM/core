package com.otilm.core.service.trust;

/**
 * What one comparison with the platform did.
 *
 * @param status whether the comparison ran
 * @param imported trust rows the comparison imported or gave the platform purpose
 * @param observed rows whose platform state was refreshed
 * @param missing rows the platform no longer carries
 * @param settled pending removals the platform finished
 */
public record ReconcileOutcome(Status status, int imported, int observed, int missing, int settled) {

    public enum Status {
        RECONCILED,
        NOT_MANAGED,
        LOCKED_ELSEWHERE,
        PLATFORM_UNREACHABLE
    }

    public static ReconcileOutcome reconciled(int imported, int observed, int missing, int settled) {
        return new ReconcileOutcome(Status.RECONCILED, imported, observed, missing, settled);
    }

    public static ReconcileOutcome notManaged() {
        return new ReconcileOutcome(Status.NOT_MANAGED, 0, 0, 0, 0);
    }

    public static ReconcileOutcome lockedElsewhere() {
        return new ReconcileOutcome(Status.LOCKED_ELSEWHERE, 0, 0, 0, 0);
    }

    public static ReconcileOutcome platformUnreachable() {
        return new ReconcileOutcome(Status.PLATFORM_UNREACHABLE, 0, 0, 0, 0);
    }

    public String summary() {
        if (status != Status.RECONCILED) {
            return status.name();
        }
        return "imported %d, observed %d, missing %d, removals settled %d"
                .formatted(imported, observed, missing, settled);
    }
}

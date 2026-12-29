package com.otilm.core.service.writer;

import com.otilm.api.model.core.discovery.DiscoveryStatus;
import com.otilm.core.dao.repository.DiscoveryCertificateRepository;
import com.otilm.core.dao.repository.DiscoveryRepository;
import com.otilm.core.model.discovery.DiscoveryRunLifecycle;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Collection;
import java.util.UUID;

/**
 * Writer bean for discovery bookkeeping and progress reporting.
 *
 * <p>
 * These writes must survive the rollback of the import unit whose outcome they record — otherwise the reason a
 * certificate was lost is destroyed by the failure that lost it. That isolation is the caller's responsibility, not
 * this bean's: methods here use {@code REQUIRED} so they compose, and the orchestrator wraps each call in
 * {@code TransactionHandler.runInNewTransaction(...)} after the import unit has returned. Calling them from inside a
 * doomed transaction discards the write.
 */
@Writer
public class DiscoveryWriter {

    private final DiscoveryCertificateRepository discoveryCertificateRepository;
    private final DiscoveryRepository discoveryRepository;

    public DiscoveryWriter(DiscoveryCertificateRepository discoveryCertificateRepository,
            DiscoveryRepository discoveryRepository) {
        this.discoveryCertificateRepository = discoveryCertificateRepository;
        this.discoveryRepository = discoveryRepository;
    }

    /**
     * Marks a discovered-certificate row as handled, whether or not the outcome was a clean import.
     *
     * @param processedError the shaped reason shared by every listed row, or {@code null} when they imported cleanly or
     * were ignored
     */
    public void markProcessed(Collection<UUID> discoveryCertificateUuids, String processedError) {
        discoveryCertificateRepository.markProcessed(discoveryCertificateUuids, processedError);
    }

    /**
     * Records a reason against a row that finished earlier in the run, leaving {@code processed} untouched.
     */
    public void recordProcessedError(Collection<UUID> discoveryCertificateUuids, String processedError) {
        discoveryCertificateRepository.updateProcessedError(discoveryCertificateUuids, processedError);
    }

    /**
     * Reports progress by discovery identifier rather than through the shared {@code Discovery} instance — see
     * {@code DiscoverySource} for why that entity must not reach a worker.
     */
    public void updateProgressMessage(UUID discoveryUuid, String message) {
        discoveryRepository.updateMessage(discoveryUuid, message);
    }

    /**
     * Releases every ended run's hold on the given connector interfaces, so they can cascade away with their connector
     * rather than being refused by the runs' {@code ON DELETE RESTRICT} reference. A run is history and outlives its
     * connector; what it can no longer say afterwards is which interface drove it.
     *
     * <p>
     * Ended runs only. A live run is driven through the association, and one created between the caller's live-run
     * check and this release keeps it: the connector's delete then fails on the reference, which is the safe outcome,
     * rather than the run going on as a v1 run under a connector that is gone.
     *
     * @return how many runs were released
     */
    public int releaseConnectorInterfaces(Collection<UUID> interfaceUuids) {
        if (interfaceUuids.isEmpty()) {
            return 0;
        }
        return discoveryRepository.releaseConnectorInterfaces(interfaceUuids, DiscoveryRunLifecycle.terminalStatuses());
    }

    /**
     * Ends a run that was refused before dispatch — terminal FAILED on both statuses, the given user-visible message,
     * the end timestamp.
     *
     * @return whether the run exists
     */
    public boolean markDispatchRefused(UUID discoveryUuid, String message) {
        return discoveryRepository.findByUuid(discoveryUuid).map(discovery -> {
            discovery.setStatus(DiscoveryStatus.FAILED);
            discovery.setConnectorStatus(DiscoveryStatus.FAILED);
            discovery.setMessage(message);
            discovery.setEndTime(OffsetDateTime.now(ZoneOffset.UTC));
            return true;
        }).orElse(false);
    }

    /**
     * Ends a v1 run Core failed to finish unless it has an end time, so a run parked in a mid-run {@code WARNING} is
     * ended too. The caller runs it in a transaction of its own; the row lock keeps a concurrent ending, and it reads
     * nothing else, so no failing read can roll the ending back.
     *
     * @return whether it ended the run; false when the run is gone or has already ended
     */
    public boolean markFailedUnlessEnded(UUID discoveryUuid, String message) {
        return discoveryRepository
                .findWithLockByUuid(discoveryUuid)
                .filter(discovery -> discovery.getEndTime() == null)
                .map(discovery -> {
                    discovery.setStatus(DiscoveryStatus.FAILED);
                    if (!DiscoveryRunLifecycle.isTerminal(discovery.getConnectorStatus())) {
                        discovery.setConnectorStatus(DiscoveryStatus.FAILED);
                    }
                    discovery.setMessage(message);
                    discovery.setEndTime(OffsetDateTime.now(ZoneOffset.UTC));
                    return true;
                })
                .orElse(false);
    }

}

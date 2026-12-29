package com.otilm.core.service.handler.discovery;

import com.otilm.api.model.client.discovery.DiscoveryDetailDto;
import com.otilm.core.dao.repository.DiscoveryRepository;
import com.otilm.core.mapper.discovery.DiscoveryDtoMapper;
import java.util.Optional;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/** Reading in a transaction keeps a caller's cached run from hiding a committed status change. */
@Component
@RequiredArgsConstructor
public class DiscoveryDetailReader {

    private final DiscoveryRepository discoveryRepository;
    private final DiscoveryDetailCounts detailCounts;

    @Transactional(readOnly = true)
    public Optional<DiscoveryDetailDto> read(UUID discoveryUuid) {
        return discoveryRepository
                .findByUuid(discoveryUuid)
                .map(discovery -> DiscoveryDtoMapper.toDetailDto(discovery, detailCounts.forRun(discovery)));
    }
}

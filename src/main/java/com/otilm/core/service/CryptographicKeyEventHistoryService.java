package com.otilm.core.service;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.core.cryptography.key.KeyEvent;
import com.otilm.api.model.core.cryptography.key.KeyEventHistoryDto;
import com.otilm.api.model.core.cryptography.key.KeyEventStatus;
import com.otilm.core.dao.entity.CryptographicKeyEventHistory;
import com.otilm.core.dao.entity.CryptographicKeyItem;

import java.util.List;
import java.util.Map;
import java.util.UUID;

public interface CryptographicKeyEventHistoryService {
    /**
     * Function to get the List of events on the key
     *
     * @param uuid UUID of the key item
     * @return List of events on the key
     * @throws NotFoundException when then item with uuid is not found
     */
    List<KeyEventHistoryDto> getKeyEventHistory(UUID uuid) throws NotFoundException;

    /**
     * Function to save multiple Events for a key in async
     *
     * @param keyEventHistories List of events
     */
    void asyncSaveAllInBatch(List<CryptographicKeyEventHistory> keyEventHistories);

    /**
     * Records an event in the history of a key item that may be saved in the same transaction.
     *
     * @param event what happened to the key item
     * @param status how it ended
     * @param message short message for the event
     * @param additionalInformation further details as key-value pairs, or {@code null}
     * @param key key item the event belongs to
     */
    void addEventHistory(KeyEvent event, KeyEventStatus status, String message,
            Map<String, Object> additionalInformation, CryptographicKeyItem key);

    /**
     * Records an event in the history of a key item already in the database.
     *
     * @param event what happened to the key item
     * @param status how it ended
     * @param message short message for the event
     * @param additionalInformation further details as key-value pairs, or {@code null}
     * @param keyUuid UUID of the key item the event belongs to
     */
    void addEventHistory(KeyEvent event, KeyEventStatus status, String message,
            Map<String, Object> additionalInformation, UUID keyUuid);
}

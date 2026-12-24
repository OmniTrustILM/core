package com.otilm.core.service.writer;

import com.otilm.core.dao.repository.notifications.NotificationProfileVersionRepository;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;

@Writer
public class NotificationProfileVersionWriter {

    private final NotificationProfileVersionRepository notificationProfileVersionRepository;

    @Autowired
    public NotificationProfileVersionWriter(NotificationProfileVersionRepository notificationProfileVersionRepository) {
        this.notificationProfileVersionRepository = notificationProfileVersionRepository;
    }

    public void detachHistoricalInstanceReferencesByNotificationInstanceRefUuid(UUID notificationInstanceRefUuid) {
        notificationProfileVersionRepository
                .detachHistoricalInstanceReferencesByNotificationInstanceRefUuid(notificationInstanceRefUuid);
    }

    public int detachNotificationInstanceRefUuid(UUID notificationInstanceRefUuid) {
        return notificationProfileVersionRepository.detachNotificationInstanceRefUuid(notificationInstanceRefUuid);
    }
}

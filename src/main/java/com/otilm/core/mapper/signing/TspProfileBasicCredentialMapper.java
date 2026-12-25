package com.otilm.core.mapper.signing;

import com.otilm.api.model.client.signing.protocols.tsp.TspBasicCredentialDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.core.dao.entity.signing.TspProfileBasicCredential;
import java.util.UUID;

public class TspProfileBasicCredentialMapper {
    private TspProfileBasicCredentialMapper() {
    }

    public static TspBasicCredentialDto mapToDto(TspProfileBasicCredential credential, String mappedUserName) {
        return mapToDto(credential.getUuid(), credential.getUsername(), credential.getMappedUserUuid(), mappedUserName);
    }

    public static TspBasicCredentialDto mapToDto(UUID credentialUuid, String username, UUID mappedUserUuid,
            String mappedUserName) {
        TspBasicCredentialDto dto = new TspBasicCredentialDto();
        dto.setUuid(credentialUuid);
        dto.setUsername(username);
        dto.setMappedUser(new NameAndUuidDto(mappedUserUuid.toString(), mappedUserName));
        return dto;
    }
}

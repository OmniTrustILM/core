package com.otilm.core.security.exception;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.exception.PlatformException;
import com.otilm.api.model.common.AuthenticationServiceExceptionDto;
import com.otilm.core.serialization.ObjectMapperFactory;
import io.swagger.v3.oas.annotations.media.Schema;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.AuthenticationException;

public class AuthenticationServiceException extends AuthenticationException implements PlatformException {

    private static final String ENTITY_NOT_UNIQUE = "ENTITY_NOT_UNIQUE";

    @Schema(description = "Exception Information", required = true)
    private AuthenticationServiceExceptionDto exception;

    public AuthenticationServiceException(String message) {
        super("Authentication Service Exception");
        ObjectMapper mapper = ObjectMapperFactory.lenientStorage();

        try {
            this.exception = mapper.readValue(message, AuthenticationServiceExceptionDto.class);
        } catch (JsonProcessingException e) {
            this.exception = new AuthenticationServiceExceptionDto(HttpStatus.INTERNAL_SERVER_ERROR.value(),
                    "Failed parsing error from Authentication Service");
        }
    }

    public AuthenticationServiceException(Integer statusCode, String message) {
        super("Authentication Service Exception");
        AuthenticationServiceExceptionDto dto = new AuthenticationServiceExceptionDto();
        dto.setMessage(message);
        dto.setStatusCode(statusCode);
        this.exception = dto;
    }

    /** Whether the Auth service refused to create an object because its name is taken. */
    public boolean isNameTaken() {
        return ENTITY_NOT_UNIQUE.equals(exception.getCode());
    }

    public AuthenticationServiceExceptionDto getException() {
        return exception;
    }

    public void setException(AuthenticationServiceExceptionDto exception) {
        this.exception = exception;
    }
}

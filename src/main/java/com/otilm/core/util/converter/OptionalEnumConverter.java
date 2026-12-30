package com.otilm.core.util.converter;

import com.otilm.api.exception.ValidationException;
import java.beans.PropertyEditorSupport;
import java.util.Optional;
import java.util.function.Function;

public class OptionalEnumConverter<E extends Enum<E>> extends PropertyEditorSupport {

    private final Function<String, E> findByCode;

    /**
     * @param findByCode returns the constant for a code, never null. For an unknown code it throws a
     * {@link ValidationException}, which makes the response a 422.
     */
    public OptionalEnumConverter(Function<String, E> findByCode) {
        this.findByCode = findByCode;
    }

    @Override
    public void setAsText(final String text) {
        setValue(Optional.of(findByCode.apply(text)));
    }
}

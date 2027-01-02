package com.otilm.core.service.store;

import com.otilm.api.model.common.attribute.common.AttributeType;
import java.util.List;
import java.util.UUID;

/** Which stored attribute content of an object a write replaces or a delete removes. */
public sealed interface AttributeContentScope {

    /** Leaves every stored value in place. */
    record Nothing() implements AttributeContentScope {
    }

    /** Every value of the object, in all its versions. */
    record Everything() implements AttributeContentScope {
    }

    record OfVersion(int objectVersion) implements AttributeContentScope {
    }

    record OfType(AttributeType type) implements AttributeContentScope {
    }

    /** Values of the type that came from the target's connector and source object. */
    record OfSource(AttributeType type) implements AttributeContentScope {
    }

    /** Values of the target's operation, purpose, version, connector and source object. */
    record OfOperation(AttributeType type) implements AttributeContentScope {
    }

    /**
     * Values of the target's operation, purpose and version, whichever connector and source object they came from. The
     * target must name an operation and a version.
     */
    record OfOperationOfAnySource(AttributeType type) implements AttributeContentScope {
    }

    /** Values of one definition, in the target's version or, for a target without one, in all versions. */
    record OfDefinition(UUID definitionUuid) implements AttributeContentScope {
    }

    record OfDefinitionsAcrossAllVersions(AttributeType type,
            List<UUID> definitionUuids) implements AttributeContentScope {

        public OfDefinitionsAcrossAllVersions {
            definitionUuids = List.copyOf(definitionUuids);
        }
    }

    record OfOtherDefinitionsAcrossAllVersions(AttributeType type,
            List<UUID> keptDefinitionUuids) implements AttributeContentScope {

        public OfOtherDefinitionsAcrossAllVersions {
            keptDefinitionUuids = List.copyOf(keptDefinitionUuids);
        }
    }
}

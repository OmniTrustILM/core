package com.otilm.core.security.authz;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.model.auth.ResourceAction;
import java.util.Collection;
import java.util.List;
import java.util.UUID;
import java.util.function.Supplier;
import org.springframework.security.access.AccessDeniedException;

/**
 * Imperative front door to the platform authorization check.
 *
 * <p>
 * Verifies that the currently authenticated principal may perform {@code action} on {@code resource} for the given
 * object UUIDs, using the same OPA {@code method} policy and group/owner-association fallback as the declarative
 * {@code @ExternalAuthorization} path. Throws {@link AccessDeniedException} on denial; returns normally on grant.
 *
 * <p>
 * <b>Runtime cost:</b> every call performs a blocking outbound HTTP request to OPA, and a denied direct check falls
 * back to owner/group repository reads plus one additional OPA request per object UUID. Do not hold a database row lock
 * or long transaction across a call.
 */
public interface AuthorizationEnforcer {

    /**
     * Authorizes {@code action} on {@code resource} for the given object UUIDs; with no UUIDs, checks the
     * resource-level permission only.
     */
    void enforce(Resource resource, ResourceAction action, SecuredUUID... objectUuids) throws AccessDeniedException;

    /**
     * Authorizes the whole set together in a single check: if access to any of the {@code objectUuids} is denied, the
     * check fails.
     */
    void enforce(Resource resource, ResourceAction action, List<SecuredUUID> objectUuids) throws AccessDeniedException;

    /**
     * Authorizes the current principal to list {@code resource} when it holds a resource-level list grant or, failing
     * that, when the resource is among the listings of its profile, which also admit a principal that owns, or through
     * a group may see, an object of the resource.
     */
    void enforceListing(Resource resource) throws AccessDeniedException;

    /**
     * Authorizes the current principal to list {@code resource} under {@code parentResource}, decided exactly as an
     * {@code @ExternalAuthorization} listing naming {@code parentResource} and {@code parentAction} decides it.
     */
    void enforceListing(Resource resource, Resource parentResource, ResourceAction parentAction)
            throws AccessDeniedException;

    /** Whether the current principal may perform {@code action} on the object, decided exactly as {@code enforce}. */
    boolean isAuthorized(Resource resource, ResourceAction action, SecuredUUID objectUuid);

    /**
     * Whether the current principal may perform {@code action} on {@code resource} as a whole, decided exactly as an
     * endpoint that checks the resource without an object.
     */
    boolean isAuthorized(Resource resource, ResourceAction action);

    /**
     * Whether the current principal may perform {@code action} on the object under its parent, decided exactly as an
     * {@code @ExternalAuthorization} naming {@code parentResource} and {@code parentAction} decides it.
     */
    boolean isAuthorized(Resource resource, ResourceAction action, SecuredUUID objectUuid, Resource parentResource,
            ResourceAction parentAction, SecuredParentUUID parentUuid);

    /**
     * Whether {@code userUuid} may perform {@code action} on the object. For the current principal the decision is made
     * against its own authentication; for anybody else, against a principal resolved for them, and a user the auth
     * service can no longer resolve is denied.
     *
     * <p>
     * A principal resolved for somebody else leaves the current security context and the actor MDC untouched, so this
     * is safe to call while acting as somebody else. On top of the cost noted above, resolving a user asks the auth
     * service (cached).
     */
    boolean isAuthorizedAs(UUID userUuid, Resource resource, ResourceAction action, SecuredUUID objectUuid);

    /**
     * Runs {@code body} as one batch of decisions for the current principal: the owner and group associations of
     * {@code objectUuids} are read together in the first query of each kind, and, while the authorization cache is
     * enabled, a principal allowed all resources is answered without OPA except on resources where it denies an object
     * (see {@link AllResourcesGrant}). Batches do not nest.
     *
     * @throws IllegalStateException when a batch is already running on this thread
     */
    <T> T batched(Resource resource, Collection<UUID> objectUuids, Supplier<T> body);
}

package com.otilm.core.security.authz;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.auth.UserProfileDto;
import com.otilm.core.logging.LoggingHelper;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authn.PlatformAuthenticationToken;
import com.otilm.core.security.authn.PlatformUserDetails;
import com.otilm.core.security.authn.client.AuthenticationInfo;
import com.otilm.core.security.authn.client.PlatformAuthenticationClient;
import com.otilm.core.util.AuthHelper;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Lazy;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

@Component
public class AuthorizationEnforcerImpl implements AuthorizationEnforcer {

    private static final Logger logger = LoggerFactory.getLogger(AuthorizationEnforcerImpl.class);

    private final ExternalAuthorizationCore core;
    private final AuthorizationScope scope;
    private final PlatformAuthenticationClient authenticationClient;
    private final ResourceListingRule resourceListingRule;

    public AuthorizationEnforcerImpl(ExternalAuthorizationCore core, AuthorizationScope scope,
            @Lazy PlatformAuthenticationClient authenticationClient, @Lazy ResourceListingRule resourceListingRule) {
        this.core = core;
        this.scope = scope;
        this.authenticationClient = authenticationClient;
        this.resourceListingRule = resourceListingRule;
    }

    @Override
    public void enforce(Resource resource, ResourceAction action, SecuredUUID... objectUuids) {
        enforce(resource, action, Arrays.asList(objectUuids));
    }

    @Override
    public void enforce(Resource resource, ResourceAction action, List<SecuredUUID> objectUuids) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        AuthorizationRequest request = AuthorizationRequest.forDirectCheck(resource, action, objectUuids);
        AuthorizationDecision decision = core.decide(authentication, request);
        if (!decision.isGranted()) {
            throw new AccessDeniedException("Access denied to %s:%s".formatted(resource.getCode(), action.getCode()));
        }
    }

    @Override
    public void enforceListing(Resource resource) {
        if (isAuthorized(resource, ResourceAction.LIST) || isListedInProfile(resource)) {
            return;
        }
        AuthHelper.setDeniedPermissionResourceAction(resource.getCode(), ResourceAction.LIST.getCode());
        throw new AccessDeniedException(
                "Access denied to %s:%s".formatted(resource.getCode(), ResourceAction.LIST.getCode()));
    }

    @Override
    public void enforceListing(Resource resource, Resource parentResource, ResourceAction parentAction) {
        if (!decide(AuthorizationRequest.forListing(resource, ResourceAction.LIST, parentResource, parentAction))) {
            throw new AccessDeniedException("Access denied to %s:%s under %s:%s"
                    .formatted(resource.getCode(), ResourceAction.LIST.getCode(), parentResource.getCode(),
                            parentAction.getCode()));
        }
    }

    private boolean isListedInProfile(Resource resource) {
        UserProfileDto profile;
        try {
            profile = AuthHelper.getUserProfile();
        } catch (ValidationException e) {
            return false;
        }
        return profile.getPermissions() != null && resourceListingRule.canList(profile, resource);
    }

    @Override
    public boolean isAuthorized(Resource resource, ResourceAction action, SecuredUUID objectUuid) {
        return decide(AuthorizationRequest.forDirectCheck(resource, action, List.of(objectUuid)));
    }

    @Override
    public boolean isAuthorized(Resource resource, ResourceAction action) {
        return decide(AuthorizationRequest.forDirectCheck(resource, action, List.of()));
    }

    @Override
    public boolean isAuthorized(Resource resource, ResourceAction action, SecuredUUID objectUuid,
            Resource parentResource, ResourceAction parentAction, SecuredParentUUID parentUuid) {
        return decide(AuthorizationRequest
                .forParentCheck(resource, action, objectUuid, parentResource, parentAction, parentUuid));
    }

    private boolean decide(AuthorizationRequest request) {
        return core.decide(SecurityContextHolder.getContext().getAuthentication(), request).isGranted();
    }

    @Override
    public boolean isAuthorizedAs(UUID userUuid, Resource resource, ResourceAction action, SecuredUUID objectUuid) {
        Authentication authentication = signedInAs(userUuid);
        if (authentication == null) {
            authentication = resolvePrincipal(userUuid);
        }
        if (authentication == null) {
            return false;
        }
        AuthorizationRequest request = AuthorizationRequest.forDirectCheck(resource, action, List.of(objectUuid));
        return core.decide(authentication, request).isGranted();
    }

    @Override
    public <T> T batched(Resource resource, Collection<UUID> objectUuids, Supplier<T> body) {
        if (SecurityContextHolder.getContext().getAuthentication() instanceof PlatformAuthenticationToken token) {
            return scope.batched(token.getPrincipal(), resource, objectUuids, body);
        }
        return body.get();
    }

    /** The current authentication when it is the user's own, so a decision for the signed-in user asks nobody else. */
    private static Authentication signedInAs(UUID userUuid) {
        Authentication current = SecurityContextHolder.getContext().getAuthentication();
        return current != null && current.getPrincipal() instanceof PlatformUserDetails user
                && userUuid.toString().equals(user.getUserUuid()) ? current : null;
    }

    /**
     * Resolving somebody replays their actor MDC, which would otherwise attribute the caller's own audited records to
     * the user being checked, so the caller's actor info is restored afterwards. A user the auth service answers for
     * anonymously no longer exists as a principal and gets no decision of their own.
     */
    private Authentication resolvePrincipal(UUID userUuid) {
        Map<String, String> callerActor = LoggingHelper.snapshotActorInfo();
        try {
            AuthenticationInfo info = authenticationClient.authenticateByUserUuid(userUuid);
            return info.isAnonymous() ? null : new PlatformAuthenticationToken(new PlatformUserDetails(info));
        } catch (Exception e) {
            logger.warn("Could not resolve user {} to authorize them: {}", userUuid, e.getMessage());
            return null;
        } finally {
            LoggingHelper.restoreActorInfo(callerActor);
        }
    }
}

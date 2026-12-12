package com.avtotet.api.identity;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;

import com.avtotet.api.security.Caller;

/**
 * Whether someone holds a role now, not only when their token was issued. A token's roles are a
 * snapshot: one taken away shows at the next refresh, up to an access token's lifetime later. For
 * what must stop at once (refunds, deleting things, another person's data), ask the identity
 * server too, through the Admin API as admin-cli:
 *
 * <pre>&#64;PreAuthorize("@roleCheck.holdsNow(authentication, 'support')")</pre>
 *
 * The role must be in the token and still held. If the Admin API cannot be asked, the answer is
 * 502, never yes: this check fails closed. Without the Admin API set up it is 501, so a route
 * using it is never quietly left to the token alone. One call per check: keep it for routes
 * that need it.
 */
@Component("roleCheck")
public class RoleCheck {

	private final AdminApiClient adminApi;

	public RoleCheck(AdminApiClient adminApi) {
		this.adminApi = adminApi;
	}

	/** The store application's role, in the token and held now. */
	public boolean holdsNow(Authentication authentication, String role) {
		Caller caller = caller(authentication);
		return caller != null && caller.hasRole(role)
			&& adminApi.currentRoles(caller.subject(), caller.clientId()).roles().contains(role);
	}

	/** A global role, in the token and held now. */
	public boolean holdsGlobalNow(Authentication authentication, String role) {
		Caller caller = caller(authentication);
		return caller != null && caller.hasGlobalRole(role)
			&& adminApi.currentRoles(caller.subject(), caller.clientId()).globalRoles().contains(role);
	}

	private static Caller caller(Authentication authentication) {
		return authentication instanceof JwtAuthenticationToken token ? Caller.from(token.getToken()) : null;
	}
}

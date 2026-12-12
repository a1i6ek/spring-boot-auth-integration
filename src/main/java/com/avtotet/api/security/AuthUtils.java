package com.avtotet.api.security;

import java.util.Optional;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

/**
 * The caller from anywhere in a request (a service, a listener), where a controller parameter
 * cannot reach. In a controller prefer the parameter {@code Caller caller}, or the
 * {@link Authorize} annotations for rules that never change.
 *
 * <p>The {@code require…} methods throw what Spring Security turns into 401 or 403.
 */
public final class AuthUtils {

	private AuthUtils() {
	}

	/** The caller, when the request carried a valid token. */
	public static Optional<Caller> currentCaller() {
		Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
		return authentication instanceof JwtAuthenticationToken token
			? Optional.of(Caller.from(token.getToken()))
			: Optional.empty();
	}

	/** The caller; 401 when there is none. */
	public static Caller caller() {
		return currentCaller().orElseThrow(() -> new AuthenticationCredentialsNotFoundException("no access token"));
	}

	/** The person's {@code sub}; 401 when there is none. */
	public static String subject() {
		return caller().subject();
	}

	public static boolean hasScope(String scope) {
		return currentCaller().map(caller -> caller.hasScope(scope)).orElse(false);
	}

	public static boolean hasRole(String role) {
		return currentCaller().map(caller -> caller.hasRole(role)).orElse(false);
	}

	/** 403 unless the token has every scope. */
	public static Caller requireScopes(String... scopes) {
		Caller caller = caller();
		if (!caller.hasAllScopes(scopes)) {
			throw new AccessDeniedException("this needs the scope " + String.join(" and ", scopes));
		}
		return caller;
	}

	/** 403 unless the token has one of the roles. */
	public static Caller requireAnyRole(String... roles) {
		Caller caller = caller();
		if (!caller.hasAnyRole(roles)) {
			throw new AccessDeniedException("this needs the role " + String.join(" or ", roles));
		}
		return caller;
	}

	/** 403 unless the token was issued to this application. */
	public static Caller requireClient(String clientId) {
		Caller caller = caller();
		if (!clientId.equals(caller.clientId())) {
			throw new AccessDeniedException("this is only for the application " + clientId);
		}
		return caller;
	}
}

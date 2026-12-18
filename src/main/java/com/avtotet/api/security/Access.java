package com.avtotet.api.security;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;

/** Used from @PreAuthorize: who the token speaks for, and the admin role (configurable, so not a literal). */
@Component("access")
public class Access {

	private final String adminRole;
	private final String adminAuthority;

	public Access(AuthProperties props) {
		this.adminRole = props.adminRole();
		this.adminAuthority = "ROLE_" + props.adminRole();
	}

	/** The configured admin role's name, for checks that take a name (RoleCheck). */
	public String adminRole() {
		return adminRole;
	}

	/**
	 * A person's token, not a service's: the identity server names a client_credentials token
	 * after the client ({@code sub} is its {@code client_id}), so a service with store.write
	 * would otherwise act as a customer of that name.
	 */
	public boolean isPerson(Authentication authentication) {
		if (!(authentication instanceof JwtAuthenticationToken token)) return false;
		String subject = token.getToken().getSubject();
		return subject != null && !subject.isBlank()
			&& !subject.equals(token.getToken().getClaimAsString("client_id"));
	}

	public boolean isAdmin(Authentication authentication) {
		return authentication != null && authentication.getAuthorities().stream()
			.anyMatch(a -> a.getAuthority().equals(adminAuthority));
	}
}

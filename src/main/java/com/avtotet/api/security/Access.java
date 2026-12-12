package com.avtotet.api.security;

import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

/** Used from @PreAuthorize: the admin role is configurable, so it cannot be a literal. */
@Component("access")
public class Access {

	private final String adminAuthority;

	public Access(AuthProperties props) {
		this.adminAuthority = "ROLE_" + props.adminRole();
	}

	public boolean isAdmin(Authentication authentication) {
		return authentication != null && authentication.getAuthorities().stream()
			.anyMatch(a -> a.getAuthority().equals(adminAuthority));
	}
}

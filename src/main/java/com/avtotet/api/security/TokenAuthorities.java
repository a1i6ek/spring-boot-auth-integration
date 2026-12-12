package com.avtotet.api.security;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;

/** A token's authorities: SCOPE_x for each scope, ROLE_x for each application role ({@code roles}). */
public class TokenAuthorities implements Converter<Jwt, Collection<GrantedAuthority>> {

	private final JwtGrantedAuthoritiesConverter scopes = new JwtGrantedAuthoritiesConverter();

	@Override
	public Collection<GrantedAuthority> convert(Jwt jwt) {
		Collection<GrantedAuthority> authorities = new ArrayList<>(scopes.convert(jwt));
		// The application's roles and the global ones stay apart: an application's "admin" is not
		// a global "admin".
		add(authorities, jwt, "roles", "ROLE_");
		add(authorities, jwt, "global_roles", "GLOBAL_ROLE_");
		return authorities;
	}

	private static void add(Collection<GrantedAuthority> authorities, Jwt jwt, String claim, String prefix) {
		if (!(jwt.getClaims().get(claim) instanceof List<?> names)) return; // absent, or not a list: none
		for (Object name : names) {
			if (name instanceof String role && !role.isBlank()) {
				authorities.add(new SimpleGrantedAuthority(prefix + role));
			}
		}
	}
}

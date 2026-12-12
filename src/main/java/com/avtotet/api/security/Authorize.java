package com.avtotet.api.security;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import org.springframework.security.access.prepost.PreAuthorize;

/**
 * What a route needs from the caller's access token, named once. Scopes come from the token's
 * {@code scope} claim as {@code SCOPE_x}; the admin role from its {@code roles} claim ({@link Access}).
 */
public final class Authorize {

	private Authorize() {
	}

	/** Reading the caller's own data: the {@code store.read} scope. */
	@Target({ ElementType.METHOD, ElementType.TYPE })
	@Retention(RetentionPolicy.RUNTIME)
	@PreAuthorize("hasAuthority('SCOPE_store.read')")
	public @interface Read {
	}

	/** Changing the caller's own data: the {@code store.write} scope. */
	@Target({ ElementType.METHOD, ElementType.TYPE })
	@Retention(RetentionPolicy.RUNTIME)
	@PreAuthorize("hasAuthority('SCOPE_store.write')")
	public @interface Write {
	}

	/** Changing the catalogue: {@code store.write} and the admin role, both in the token. */
	@Target({ ElementType.METHOD, ElementType.TYPE })
	@Retention(RetentionPolicy.RUNTIME)
	@PreAuthorize("hasAuthority('SCOPE_store.write') and @access.isAdmin(authentication)")
	public @interface CatalogAdmin {
	}
}

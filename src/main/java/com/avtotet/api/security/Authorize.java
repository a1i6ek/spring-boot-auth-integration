package com.avtotet.api.security;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import org.springframework.security.access.prepost.PreAuthorize;

/**
 * What a route needs from the caller's access token, named once. From the token
 * ({@link TokenAuthorities}): scopes as {@code SCOPE_x}, the application's roles ({@code roles})
 * as {@code ROLE_x}, and global roles ({@code global_roles}) as {@code GLOBAL_ROLE_x}.
 *
 * <pre>
 * &#64;Authorize.Read                    the store.read scope
 * &#64;Authorize.Role("support")         the store application's support role
 * &#64;Authorize.GlobalRole("staff")     the global staff role
 * </pre>
 *
 * Roles in a token are what the person held when it was issued: a role taken away shows at the
 * next refresh. Where that is too late, ask the identity server ({@code RoleCheck}).
 */
public final class Authorize {

	private Authorize() {
	}

	/** Reading the caller's own data: the {@code store.read} scope, in a person's token. */
	@Target({ ElementType.METHOD, ElementType.TYPE })
	@Retention(RetentionPolicy.RUNTIME)
	@PreAuthorize("hasAuthority('SCOPE_store.read') and @access.isPerson(authentication)")
	public @interface Read {
	}

	/** Changing the caller's own data: the {@code store.write} scope, in a person's token. */
	@Target({ ElementType.METHOD, ElementType.TYPE })
	@Retention(RetentionPolicy.RUNTIME)
	@PreAuthorize("hasAuthority('SCOPE_store.write') and @access.isPerson(authentication)")
	public @interface Write {
	}

	/** One of the store application's roles (the token's {@code roles}), by name. */
	@Target({ ElementType.METHOD, ElementType.TYPE })
	@Retention(RetentionPolicy.RUNTIME)
	@PreAuthorize("hasRole('{value}')")
	public @interface Role {
		String value();
	}

	/** A global role (the token's {@code global_roles}), by name. */
	@Target({ ElementType.METHOD, ElementType.TYPE })
	@Retention(RetentionPolicy.RUNTIME)
	@PreAuthorize("hasAuthority('GLOBAL_ROLE_{value}')")
	public @interface GlobalRole {
		String value();
	}

	/** Changing the catalogue: {@code store.write} and the admin role, both in the token. */
	@Target({ ElementType.METHOD, ElementType.TYPE })
	@Retention(RetentionPolicy.RUNTIME)
	@PreAuthorize("hasAuthority('SCOPE_store.write') and @access.isAdmin(authentication)")
	public @interface CatalogAdmin {
	}
}

package com.avtotet.api.security;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Who is calling, read from a checked access token: the person ({@code sub}), the application
 * acting for them ({@code client_id}), and what the token allows ({@code scope}, {@code roles}).
 * Take it as a controller parameter ({@code Caller caller}) or from {@link AuthUtils#caller()}.
 *
 * @param subject   the person's stable id: key your data on this, never on an email
 * @param clientId  the application the token was issued to
 * @param scopes    the scopes granted, e.g. store.read
 * @param roles     the application roles, when the application asserts them
 * @param audience  the APIs the token is for; this one among them, or it was refused
 * @param sessionId the identity server's session, when the token names one
 * @param issuedAt  when the token was issued
 * @param expiresAt when it stops being accepted
 * @param token     the token itself, to pass on to the identity server (userinfo, introspection)
 */
public record Caller(
	String subject,
	String clientId,
	Set<String> scopes,
	Set<String> roles,
	List<String> audience,
	String sessionId,
	Instant issuedAt,
	Instant expiresAt,
	String token) {

	public static Caller from(Jwt jwt) {
		String scope = jwt.getClaimAsString("scope");
		return new Caller(
			jwt.getSubject(),
			jwt.getClaimAsString("client_id"),
			scope == null || scope.isBlank() ? Set.of() : Set.copyOf(List.of(scope.trim().split("\\s+"))),
			Set.copyOf(orEmpty(jwt.getClaimAsStringList("roles"))),
			orEmpty(jwt.getAudience()),
			jwt.getClaimAsString("sid"),
			jwt.getIssuedAt(),
			jwt.getExpiresAt(),
			jwt.getTokenValue());
	}

	public boolean hasScope(String scope) {
		return scopes.contains(scope);
	}

	public boolean hasAllScopes(String... wanted) {
		return scopes.containsAll(List.of(wanted));
	}

	public boolean hasRole(String role) {
		return roles.contains(role);
	}

	public boolean hasAnyRole(String... wanted) {
		return List.of(wanted).stream().anyMatch(roles::contains);
	}

	/** Seconds until the token expires; 0 once it has. */
	public long secondsLeft() {
		return expiresAt == null ? 0 : Math.max(0, expiresAt.getEpochSecond() - Instant.now().getEpochSecond());
	}

	/** What may be shown back to the caller: everything but the token. */
	public Summary summary() {
		return new Summary(subject, clientId, new TreeSet<>(scopes), new TreeSet<>(roles), audience, sessionId,
			issuedAt, expiresAt, secondsLeft());
	}

	public record Summary(String subject, String clientId, Collection<String> scopes, Collection<String> roles,
		List<String> audience, String sessionId, Instant issuedAt, Instant expiresAt, long secondsLeft) {
	}

	@Override
	public String toString() {
		// Never the token: a Caller may end up in a log line.
		return "Caller[subject=" + subject + ", clientId=" + clientId + ", scopes=" + scopes + ", roles=" + roles + "]";
	}

	private static <T> List<T> orEmpty(List<T> values) {
		return values == null ? List.of() : values;
	}
}

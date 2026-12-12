package com.avtotet.api.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.List;
import java.util.function.UnaryOperator;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.security.oauth2.jwt.Jwt;

/** The checks every access token passes before any route sees it (RFC 9068). */
class TokenChecksTests {

	private static final AuthProperties PROPS =
		AuthProperties.of("https://id.test", "http://store.test");

	private static Jwt.Builder good() {
		Instant now = Instant.now();
		return Jwt.withTokenValue("token")
			.header("alg", "RS256")
			.header("typ", "at+jwt")
			.issuer("https://id.test")
			.audience(List.of("http://store.test"))
			.subject("ada")
			.claim("client_id", "store-web")
			.claim("jti", "j-1")
			.issuedAt(now.minusSeconds(5))
			.expiresAt(now.plusSeconds(300));
	}

	static List<Arguments> tokens() {
		return List.of(
			Arguments.of("a good token", (UnaryOperator<Jwt.Builder>) b -> b, true),
			Arguments.of("an ID token's typ", (UnaryOperator<Jwt.Builder>) b -> b.header("typ", "JWT"), false),
			Arguments.of("another issuer", (UnaryOperator<Jwt.Builder>) b -> b.issuer("http://evil.test"), false),
			Arguments.of("another API", (UnaryOperator<Jwt.Builder>) b -> b.audience(List.of("http://other.test")), false),
			Arguments.of("an expired token", (UnaryOperator<Jwt.Builder>) b -> b
				.issuedAt(Instant.now().minusSeconds(900)).expiresAt(Instant.now().minusSeconds(600)), false));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("tokens")
	void accepts(String name, UnaryOperator<Jwt.Builder> change, boolean accepted) {
		var result = AccessTokens.validator(PROPS).validate(change.apply(good()).build());
		assertThat(result.hasErrors()).as(name).isEqualTo(!accepted);
	}

	@ParameterizedTest(name = "roles {0}, global {1} → {2}")
	@MethodSource("roles")
	void readsScopesAndRoles(Object roles, Object globalRoles, List<String> authorities) {
		var jwt = good().claim("scope", "store.read").claim("roles", roles).claim("global_roles", globalRoles).build();
		assertThat(new TokenAuthorities().convert(jwt))
			.extracting(Object::toString)
			.containsExactlyInAnyOrderElementsOf(authorities);
	}

	static List<Arguments> roles() {
		return List.of(
			Arguments.of(List.of(), List.of(), List.of("SCOPE_store.read")),
			Arguments.of(List.of("store-admin"), List.of(), List.of("SCOPE_store.read", "ROLE_store-admin")),
			Arguments.of(List.of("editor"), List.of("staff"),
				List.of("SCOPE_store.read", "ROLE_editor", "GLOBAL_ROLE_staff")),
			// the same name in both stays two different things
			Arguments.of(List.of("admin"), List.of("admin"), List.of("SCOPE_store.read", "ROLE_admin", "GLOBAL_ROLE_admin")),
			// a claim that is not a list of names grants nothing
			Arguments.of("store-admin", List.of(7, ""), List.of("SCOPE_store.read")));
	}
}

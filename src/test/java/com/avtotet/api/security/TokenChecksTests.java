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
		new AuthProperties("http://id.test", "http://id.test/jwks", "http://store.test", "store-admin");

	private static Jwt.Builder good() {
		Instant now = Instant.now();
		return Jwt.withTokenValue("token")
			.header("alg", "RS256")
			.header("typ", "at+jwt")
			.issuer("http://id.test")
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
		var result = SecurityConfig.tokenValidator(PROPS).validate(change.apply(good()).build());
		assertThat(result.hasErrors()).as(name).isEqualTo(!accepted);
	}

	@ParameterizedTest(name = "roles {0} → {1}")
	@MethodSource("roles")
	void readsScopesAndRoles(List<String> roles, List<String> authorities) {
		var jwt = good().claim("scope", "store.read").claim("roles", roles).build();
		assertThat(new TokenAuthorities().convert(jwt))
			.extracting(Object::toString)
			.containsExactlyInAnyOrderElementsOf(authorities);
	}

	static List<Arguments> roles() {
		return List.of(
			Arguments.of(List.of(), List.of("SCOPE_store.read")),
			Arguments.of(List.of("store-admin"), List.of("SCOPE_store.read", "ROLE_store-admin")));
	}
}

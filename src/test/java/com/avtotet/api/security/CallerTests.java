package com.avtotet.api.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

class CallerTests {

	private static Jwt.Builder jwt() {
		return Jwt.withTokenValue("the-token")
			.header("alg", "RS256")
			.subject("ada")
			.claim("client_id", "store-web")
			.claim("scope", "openid store.read  store.write")
			.claim("roles", List.of("store-admin"))
			.claim("global_roles", List.of("staff"))
			.claim("sid", "sid-1")
			.audience(List.of("http://store.test"))
			.issuedAt(Instant.now().minusSeconds(10))
			.expiresAt(Instant.now().plusSeconds(290));
	}

	@Test
	void readsWhoAndWhatFromTheToken() {
		Caller caller = Caller.from(jwt().build());
		assertThat(caller.subject()).isEqualTo("ada");
		assertThat(caller.clientId()).isEqualTo("store-web");
		assertThat(caller.scopes()).containsExactlyInAnyOrder("openid", "store.read", "store.write");
		assertThat(caller.roles()).containsExactly("store-admin");
		assertThat(caller.globalRoles()).containsExactly("staff");
		assertThat(caller.hasGlobalRole("staff")).isTrue();
		assertThat(caller.hasRole("staff")).isFalse(); // a global role is not an application role
		assertThat(caller.sessionId()).isEqualTo("sid-1");
		assertThat(caller.secondsLeft()).isBetween(280L, 290L);
	}

	@Test
	void answersScopeAndRoleQuestions() {
		Caller caller = Caller.from(jwt().build());
		assertThat(caller.hasScope("store.read")).isTrue();
		assertThat(caller.hasScope("store")).isFalse();
		assertThat(caller.hasAllScopes("store.read", "store.write")).isTrue();
		assertThat(caller.hasAllScopes("store.read", "admin.write")).isFalse();
		assertThat(caller.hasAnyRole("support", "store-admin")).isTrue();
		assertThat(caller.hasRole("support")).isFalse();
	}

	@Test
	void takesATokenWithNoScopeOrRoles() {
		Caller caller = Caller.from(Jwt.withTokenValue("t").header("alg", "RS256").subject("bob")
			.expiresAt(Instant.now().minusSeconds(1)).build());
		assertThat(caller.scopes()).isEmpty();
		assertThat(caller.roles()).isEmpty();
		assertThat(caller.audience()).isEmpty();
		assertThat(caller.secondsLeft()).isZero();
	}

	@Test
	void ignoresRoleClaimsThatAreNotListsOfNames() {
		Caller caller = Caller.from(jwt().claim("roles", "store-admin").claim("global_roles", List.of("staff", 7, "")).build());
		assertThat(caller.roles()).isEmpty();
		assertThat(caller.globalRoles()).containsExactly("staff");
	}

	@Test
	void neverShowsTheTokenInLogsOrSummaries() {
		Caller caller = Caller.from(jwt().build());
		assertThat(caller.toString()).doesNotContain("the-token");
		assertThat(caller.summary().toString()).doesNotContain("the-token");
	}
}

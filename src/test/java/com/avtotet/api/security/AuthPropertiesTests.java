package com.avtotet.api.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Settings are checked at start-up, and say what to fix. */
class AuthPropertiesTests {

	@Test
	void theKeysFollowTheIssuerUnlessSet() {
		assertThat(AuthProperties.of("https://id.example.com", "https://api.example.com").jwksUri())
			.isEqualTo("https://id.example.com/.well-known/jwks.json");
		assertThat(new AuthProperties("https://id.example.com", "api", "https://keys.example.com/jwks", "admin", null).jwksUri())
			.isEqualTo("https://keys.example.com/jwks");
	}

	@ParameterizedTest
	@ValueSource(strings = { "http://localhost:5173", "http://127.0.0.1:5173", "http://[::1]:5173", "https://id.example.com" })
	void plainHttpOnlyOnThisMachine(String issuer) {
		assertThat(AuthProperties.of(issuer, "api").issuer()).isEqualTo(issuer);
	}

	@ParameterizedTest
	@ValueSource(strings = { "http://id.example.com", "http://10.0.0.5", "ftp://id.example.com", "id.example.com", "not a url" })
	void refusesAnIssuerThatIsNotHttpsElsewhere(String issuer) {
		assertThatIllegalArgumentException().isThrownBy(() -> AuthProperties.of(issuer, "api"))
			.withMessageContaining("ISSUER");
	}

	@Test
	void refusesAnIssuerWithATrailingSlashOrQuery() {
		assertThatIllegalArgumentException().isThrownBy(() -> AuthProperties.of("https://id.example.com/", "api"))
			.withMessageContaining("trailing slash");
		assertThatIllegalArgumentException().isThrownBy(() -> AuthProperties.of("https://id.example.com?x=1", "api"));
	}

	@Test
	void requiresTheIssuerAndAudience() {
		assertThatIllegalArgumentException().isThrownBy(() -> AuthProperties.of("", "api")).withMessageContaining("ISSUER");
		assertThatIllegalArgumentException().isThrownBy(() -> AuthProperties.of("https://id.example.com", " "))
			.withMessageContaining("API_RESOURCE");
		// application-prod.properties with the variable never set
		assertThatIllegalArgumentException().isThrownBy(() -> AuthProperties.of("${ISSUER}", "api"))
			.withMessage("store.auth.issuer (ISSUER) is required");
	}

	@Test
	void refusesInsecureKeysAndAnEmptyAdminRole() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new AuthProperties("https://id.example.com", "api", "http://keys.example.com", "admin", null))
			.withMessageContaining("JWKS_URI");
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new AuthProperties("https://id.example.com", "api", null, " ", null))
			.withMessageContaining("ADMIN_ROLE");
	}

	@Test
	void introspectionNeedsBothCredentialsOrNeither() {
		assertThat(new AuthProperties.Introspection(null, null).enabled()).isFalse();
		assertThat(new AuthProperties.Introspection("api", "secret").enabled()).isTrue();
		assertThatIllegalArgumentException().isThrownBy(() -> new AuthProperties.Introspection("api", ""));
		assertThatIllegalArgumentException().isThrownBy(() -> new AuthProperties.Introspection(null, "secret"));
	}

	@Test
	void neverPrintsTheIntrospectionSecret() {
		var auth = new AuthProperties("https://id.example.com", "api", null, "admin",
			new AuthProperties.Introspection("store-api", "s3cret"));
		assertThat(auth.toString()).doesNotContain("s3cret").contains("store-api");
	}
}

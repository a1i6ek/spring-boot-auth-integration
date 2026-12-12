package com.avtotet.api.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.client.RestTemplate;

/**
 * Checks every access token locally, as docs/clients.md "Checking a token at an API" lists:
 * typ at+jwt, signature by the issuer's JWKS, iss, aud, exp/iat, then scope per route.
 */
@Configuration
@EnableMethodSecurity
public class SecurityConfig {

	@Bean
	SecurityFilterChain api(HttpSecurity http) throws Exception {
		http
			.csrf(csrf -> csrf.disable()) // bearer tokens only, no cookies
			.sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
			.authorizeHttpRequests(auth -> auth
				.requestMatchers(HttpMethod.GET, "/api/products", "/api/products/*", "/api/categories").permitAll()
				.requestMatchers("/actuator/health", "/error").permitAll()
				.anyRequest().authenticated())
			.oauth2ResourceServer(rs -> rs.jwt(jwt -> jwt.jwtAuthenticationConverter(authenticationConverter())));
		return http.build();
	}

	@Bean
	JwtDecoder jwtDecoder(AuthProperties props) {
		// HttpURLConnection speaks HTTP/1.1 only: the JDK HttpClient asks plain http to upgrade
		// to HTTP/2, which the development sign-in server never answers (docs/clients.md).
		RestTemplate http = new RestTemplate(new SimpleClientHttpRequestFactory());

		NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(props.jwksUri())
			.restOperations(http)
			.validateType(false) // the at+jwt check is the validator's, below
			.build();

		decoder.setJwtValidator(tokenValidator(props));
		return decoder;
	}

	/** RFC 9068: typ at+jwt, this issuer, this API in aud, and a live exp/iat. */
	static OAuth2TokenValidator<Jwt> tokenValidator(AuthProperties props) {
		return JwtValidators.createAtJwtValidator()
			.issuer(props.issuer())
			.audience(props.audience())
			.build();
	}

	private static JwtAuthenticationConverter authenticationConverter() {
		JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
		converter.setJwtGrantedAuthoritiesConverter(new TokenAuthorities());
		return converter;
	}
}

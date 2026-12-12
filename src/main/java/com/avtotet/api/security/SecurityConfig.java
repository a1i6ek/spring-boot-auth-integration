package com.avtotet.api.security;

import java.net.MalformedURLException;
import java.net.URI;
import java.util.Set;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Checks every access token locally, as docs/clients.md "Checking a token at an API" lists:
 * typ at+jwt, signature by the issuer's JWKS, iss, aud, exp/iat, then scope per route.
 */
@Configuration
@EnableMethodSecurity
public class SecurityConfig {

	/** What a token may be signed with; never none or a shared secret. */
	static final Set<SignatureAlgorithm> SIGNING_ALGORITHMS =
		Set.of(SignatureAlgorithm.RS256, SignatureAlgorithm.PS256, SignatureAlgorithm.ES256);

	@Bean
	SecurityFilterChain api(HttpSecurity http) throws Exception {
		http
			.csrf(AbstractHttpConfigurer::disable) // bearer tokens only, no cookies
			.sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
			.authorizeHttpRequests(auth -> auth
				.requestMatchers(HttpMethod.GET, "/api/products", "/api/products/*", "/api/categories").permitAll()
				.requestMatchers(HttpMethod.GET, "/api/examples/public", "/api/examples/discovery", "/api/examples/keys").permitAll()
				.requestMatchers("/actuator/health", "/error").permitAll()
				.anyRequest().authenticated())
			.oauth2ResourceServer(rs -> rs.jwt(jwt -> jwt.jwtAuthenticationConverter(authenticationConverter())));
		return http.build();
	}

	@Bean
	JwtDecoder jwtDecoder(AuthProperties props) throws MalformedURLException {
		// Nimbus fetches the keys itself, over HttpURLConnection (HTTP/1.1: the JDK HttpClient
		// asks plain http to upgrade to HTTP/2, which some development servers never answer),
		// with timeouts and a size limit. Cached, refreshed ahead of expiry, refetched at most
		// every 30 s for a key it has not seen (rotation), and retried once.
		JWKSource<SecurityContext> keys = JWKSourceBuilder
			.<SecurityContext>create(URI.create(props.jwksUri()).toURL(),
				new DefaultResourceRetriever(2_000, 2_000, 64 * 1024))
			.retrying(true)
			.build();

		NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSource(keys)
			.jwsAlgorithms(algorithms -> algorithms.addAll(SIGNING_ALGORITHMS))
			// RFC 9068 §4: an access token is typed at+jwt, so an ID token is never taken for one.
			.jwtProcessorCustomizer(processor -> processor
				.setJWSTypeVerifier(new DefaultJOSEObjectTypeVerifier<>(new JOSEObjectType("at+jwt"))))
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

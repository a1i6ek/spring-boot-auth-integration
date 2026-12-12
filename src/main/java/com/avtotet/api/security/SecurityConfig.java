package com.avtotet.api.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.event.EventListener;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.core.annotation.AnnotationTemplateExpressionDefaults;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;

/**
 * Who may call what. Every request needs a valid access token except the routes listed in
 * {@link #PUBLIC_READS} and {@link #ALWAYS_OPEN}; what a token allows is then decided on each
 * controller method ({@link Authorize}). How a token is checked: {@link AccessTokens}.
 *
 * <p>The API is stateless and takes bearer tokens only: no cookies, so no CSRF to defend; no
 * session; no CORS, because browsers never call it directly (the store web app calls it from its
 * server). To let a browser app call it, add a {@code CorsConfigurationSource} bean naming its
 * origin, never {@code *}.
 */
@Configuration
@EnableMethodSecurity
public class SecurityConfig {

	private static final Logger log = LoggerFactory.getLogger(SecurityConfig.class);

	/** GET routes anyone may call, signed in or not. */
	static final String[] PUBLIC_READS = {
		"/api/products", "/api/products/*", "/api/categories",
		"/api/examples/public", "/api/examples/discovery", "/api/examples/keys",
	};

	/** Open for every method: health for load balancers, and Spring's error page. */
	static final String[] ALWAYS_OPEN = { "/actuator/health", "/actuator/health/**", "/error" };

	@Bean
	SecurityFilterChain api(HttpSecurity http) throws Exception {
		return http
			.authorizeHttpRequests(routes -> routes
				.requestMatchers(HttpMethod.GET, PUBLIC_READS).permitAll()
				.requestMatchers(ALWAYS_OPEN).permitAll()
				.anyRequest().authenticated())
			.oauth2ResourceServer(server -> server.jwt(jwt -> jwt.jwtAuthenticationConverter(authorities())))
			.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
			.csrf(AbstractHttpConfigurer::disable)
			.headers(headers -> headers
				// JSON only: nothing here should ever run as a page, load anything or be framed.
				.contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'none'; frame-ancestors 'none'"))
				.referrerPolicy(referrer -> referrer.policy(ReferrerPolicy.NO_REFERRER)))
			// Also on by default: nosniff, X-Frame-Options DENY, Cache-Control no-store,
			// and HSTS on https requests (behind a proxy: server.forward-headers-strategy).
			.build();
	}

	/** Lets @Authorize.Role("x") fill its name into the expression. Static: read before other beans. */
	@Bean
	static AnnotationTemplateExpressionDefaults annotationTemplates() {
		return new AnnotationTemplateExpressionDefaults();
	}

	@Bean
	JwtDecoder jwtDecoder(AuthProperties auth) {
		return AccessTokens.decoder(auth);
	}

	/** scope → SCOPE_x and roles → ROLE_x, for @Authorize and @PreAuthorize. */
	private static JwtAuthenticationConverter authorities() {
		JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
		converter.setJwtGrantedAuthoritiesConverter(new TokenAuthorities());
		return converter;
	}

	/** One line at start-up saying what this API trusts, so a wrong setting shows at once. */
	@EventListener(ApplicationReadyEvent.class)
	void summarise(ApplicationReadyEvent ready) {
		Environment env = ready.getApplicationContext().getEnvironment();
		AuthProperties auth = ready.getApplicationContext().getBean(AuthProperties.class);
		var adminApi = ready.getApplicationContext().getBean(com.avtotet.api.identity.AdminApiProperties.class);
		log.info("Accepting access tokens from {} for {} (keys: {}); admin role {}; introspection {}; Admin API {}; example routes {}",
			auth.issuer(), auth.audience(), auth.jwksUri(), auth.adminRole(),
			auth.introspection().enabled() ? "on" : "off",
			adminApi.enabled() ? "as admin-cli at " + adminApi.url() + " " + adminApi.scopes() : "off",
			env.getProperty("store.examples.enabled", Boolean.class, false) ? "on" : "off");
	}
}

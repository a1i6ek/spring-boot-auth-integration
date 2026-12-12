package com.avtotet.api.examples;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.JwtRequestPostProcessor;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import com.avtotet.api.identity.IdentityServerClient;

@SpringBootTest
@AutoConfigureMockMvc
class AuthExamplesTests {

	@Autowired
	MockMvc mvc;

	@MockitoBean
	IdentityServerClient identity;

	/** A token as the identity server issues it, with authorities as TokenAuthorities makes them. */
	private static JwtRequestPostProcessor token(String scope, String... roles) {
		return jwt()
			.jwt(t -> t.subject("ada").claim("client_id", "store-web").claim("scope", scope).claim("roles", List.of(roles)))
			.authorities(authorities(scope, roles));
	}

	private static List<GrantedAuthority> authorities(String scope, String... roles) {
		var all = new java.util.ArrayList<GrantedAuthority>();
		for (String s : scope.split(" ")) all.add(new SimpleGrantedAuthority("SCOPE_" + s));
		for (String r : roles) all.add(new SimpleGrantedAuthority("ROLE_" + r));
		return all;
	}

	@Test
	void thePublicRouteGreetsAnyoneAndNamesASignedInCaller() throws Exception {
		mvc.perform(get("/api/examples/public"))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.signedIn").value(false))
			.andExpect(jsonPath("$.subject").value("anonymous"));
		mvc.perform(get("/api/examples/public").with(token("store.read")))
			.andExpect(jsonPath("$.signedIn").value(true))
			.andExpect(jsonPath("$.subject").value("ada"));
	}

	@Test
	void meSummarisesTheCallerWithoutTheToken() throws Exception {
		mvc.perform(get("/api/examples/me")).andExpect(status().isUnauthorized());
		mvc.perform(get("/api/examples/me").with(token("openid store.read", "store-admin")))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.subject").value("ada"))
			.andExpect(jsonPath("$.clientId").value("store-web"))
			.andExpect(jsonPath("$.scopes").value(org.hamcrest.Matchers.contains("openid", "store.read")))
			.andExpect(jsonPath("$.roles[0]").value("store-admin"))
			.andExpect(jsonPath("$.token").doesNotExist());
	}

	@Test
	void scopesAreCheckedByAnnotationAndInCode() throws Exception {
		mvc.perform(get("/api/examples/read").with(token("openid"))).andExpect(status().isForbidden());
		mvc.perform(get("/api/examples/read").with(token("store.read"))).andExpect(status().isOk());
		mvc.perform(get("/api/examples/write").with(token("store.read"))).andExpect(status().isForbidden());
		mvc.perform(get("/api/examples/write").with(token("store.write"))).andExpect(status().isOk());
	}

	@Test
	void theAdminRouteNeedsTheRole() throws Exception {
		mvc.perform(get("/api/examples/admin").with(token("store.write"))).andExpect(status().isForbidden());
		mvc.perform(get("/api/examples/admin").with(token("store.write", "store-admin"))).andExpect(status().isOk());
	}

	@Test
	void checkAnswersInsteadOfRefusing() throws Exception {
		mvc.perform(get("/api/examples/check?scope=store.write&role=store-admin").with(token("store.read")))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.hasScope").value(false))
			.andExpect(jsonPath("$.hasRole").value(false));
	}

	@Test
	void userinfoPassesTheCallersOwnTokenOn() throws Exception {
		when(identity.userinfo(anyString())).thenAnswer(call -> Map.of("sub", "ada", "seenToken", call.getArgument(0)));
		mvc.perform(get("/api/examples/userinfo").with(token("openid")))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.sub").value("ada"))
			.andExpect(jsonPath("$.seenToken").value("token"));
	}

	@Test
	void discoveryAndKeysAreOpenAndShowOnlyWhatIsPublic() throws Exception {
		when(identity.discovery()).thenReturn(Map.of("issuer", "http://id.test", "token_endpoint", "http://id.test/t",
			"some_private_extension", "x"));
		when(identity.keys()).thenReturn(Map.of("keys", List.of(Map.of("kid", "k-1", "kty", "RSA", "n", "…", "e", "AQAB"))));

		mvc.perform(get("/api/examples/discovery"))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.issuer").value("http://id.test"))
			.andExpect(jsonPath("$.some_private_extension").doesNotExist());
		mvc.perform(get("/api/examples/keys"))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$[0].kid").value("k-1"))
			.andExpect(jsonPath("$[0].n").doesNotExist());
	}
}

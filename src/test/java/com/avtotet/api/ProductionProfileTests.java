package com.avtotet.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import com.avtotet.api.examples.AuthExamplesController;
import com.avtotet.api.security.AuthProperties;

/** The prod profile: settings from the environment, and no example routes. */
@SpringBootTest(properties = { "ISSUER=https://id.example.com", "API_RESOURCE=https://api.example.com" })
@AutoConfigureMockMvc
@ActiveProfiles("prod")
class ProductionProfileTests {

	@Autowired
	ApplicationContext context;

	@Autowired
	MockMvc mvc;

	@Test
	void takesItsIssuerAndAudienceFromTheEnvironment() {
		AuthProperties auth = context.getBean(AuthProperties.class);
		assertThat(auth.issuer()).isEqualTo("https://id.example.com");
		assertThat(auth.audience()).isEqualTo("https://api.example.com");
		assertThat(auth.jwksUri()).isEqualTo("https://id.example.com/.well-known/jwks.json");
	}

	@Test
	void hasNoExampleRoutes() throws Exception {
		assertThat(context.getBeanNamesForType(AuthExamplesController.class)).isEmpty();
		mvc.perform(get("/api/examples/me").with(SecurityMockMvcRequestPostProcessors.jwt()))
			.andExpect(status().isNotFound());
	}
}

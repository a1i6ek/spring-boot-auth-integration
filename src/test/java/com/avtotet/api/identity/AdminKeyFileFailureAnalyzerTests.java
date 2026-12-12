package com.avtotet.api.identity;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.BeanCreationException;

/** A key-file problem at start-up reads as a short report, not a stack trace. */
class AdminKeyFileFailureAnalyzerTests {

	@Test
	void saysWhatIsWrongAndWhatToDo() {
		var cause = new AdminKeyFileException("ADMIN_CLI_KEY_FILE names x.json, but there is no file at /app/x.json");
		var analysis = new AdminKeyFileFailureAnalyzer().analyze(new BeanCreationException("adminApiClient", "failed", cause));
		assertThat(analysis).isNotNull();
		assertThat(analysis.getDescription()).contains("there is no file at /app/x.json");
		assertThat(analysis.getAction()).contains("Generate a new key", "ADMIN_CLI_KEY_FILE=");
	}
}

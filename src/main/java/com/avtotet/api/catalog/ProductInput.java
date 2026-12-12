package com.avtotet.api.catalog;

import java.math.BigDecimal;

public record ProductInput(
	String name,
	String description,
	String category,
	BigDecimal price,
	String emoji,
	Integer stock) {
}

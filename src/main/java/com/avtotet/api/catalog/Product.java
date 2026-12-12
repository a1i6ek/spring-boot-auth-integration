package com.avtotet.api.catalog;

import java.math.BigDecimal;

public record Product(
	String id,
	String name,
	String description,
	String category,
	BigDecimal price,
	String emoji,
	int stock) {
}

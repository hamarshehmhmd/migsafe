-- Expand: nullable column, no default rewrite
ALTER TABLE orders ADD COLUMN amount_v2 numeric(12, 2);

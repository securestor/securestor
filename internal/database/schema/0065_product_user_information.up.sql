-- What the users of a product have to be told (Cyber Resilience Act, Annex II),
-- as far as the product has no column for it: products.UserInformation.
ALTER TABLE products ADD COLUMN user_information JSONB NOT NULL DEFAULT '{}';

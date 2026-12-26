-- Search entity of indicators. A migration of its own: a new enum value must be
-- committed before 23_indicators.sql uses it.
alter type search_entity add value 'indicator';

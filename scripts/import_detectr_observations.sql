-- Run with psql -X --single-transaction -v ON_ERROR_STOP=1 -v delivery_tenant=... -f ...
CREATE TEMP TABLE observation_input (payload text) ON COMMIT DROP;
\copy observation_input(payload) FROM PSTDIN WITH (FORMAT csv, DELIMITER E'\x02', QUOTE E'\x01', ESCAPE E'\x01')
SELECT lookout.project_detectr_observation(:'delivery_tenant', payload::json->>'publication_id', payload)
FROM observation_input;

# Mi cartera · Dashboard semanal

Página del dashboard de cartera KAM (órdenes, GMV, markdown, burn Rappi, Ads, availability) por semana y por mes.

- Los datos se publican cada mañana desde Snowflake en `data/`, **cifrados** (AES-256-GCM). La página pide la clave una vez por dispositivo.
- `tools/publicar.py` cifra los periodos y regenera `data/index.json`.

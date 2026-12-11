# The executable fixed template is authsvc.adapters.deployment.template.render_compose.
# Services and ports are fixed. Compose reads the configuration from standard input.
services:
  postgres:
    image: docker.io/library/postgres@${ACCEPTED_POSTGRES_INDEX_DIGEST}
    platform: linux/amd64
    environment:
      POSTGRES_DB: keycloak
      POSTGRES_USER: keycloak
      POSTGRES_PASSWORD_FILE: /run/secrets/pg_password
    volumes: [pgdata:/var/lib/postgresql]
    secrets: [pg_password]
  keycloak:
    image: quay.io/keycloak/keycloak@${ACCEPTED_KEYCLOAK_INDEX_DIGEST}
    platform: linux/amd64
    command: [start-dev, --health-enabled=true, --metrics-enabled=true, --http-enabled=true, --http-management-port=9000]
    ports:
      - '127.0.0.1:${KEYCLOAK_HTTP}:8080'
      - '127.0.0.1:${KEYCLOAK_HTTP_PLUS_ONE}:9000'
    secrets: [pg_password, bootstrap_password]
volumes:
  pgdata: {}

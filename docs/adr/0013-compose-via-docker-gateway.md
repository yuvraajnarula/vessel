# ADR 0013: Use Docker Compose through the compatibility gateway

- **Context:** Compose is a separate orchestration client with a large and
  evolving surface. Native Compose support would duplicate that client while
  Vessel is building its Docker Engine API gateway.
- **Decision:** Do not implement a native Compose command or file format.
  Users who want Compose should point the real `docker compose` client at
  Vessel's Docker compatibility gateway (phase 11).
- **Consequences:** Vessel avoids maintaining a second orchestration API.
  Compose compatibility depends on the gateway implementing the API operations
  Compose needs; revisit only if users cannot use the Docker client.

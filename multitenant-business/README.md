# Multitenant business sample

The [Keycloak proof](keycloak/README.md) checks signed access tokens, key rollover and live session revocation at tenant dispatch. The [order replay proof](order-replay-proof/) includes a live worker scenario that combines Keycloak with PostgreSQL and RabbitMQ. It also keeps two independent recovery and synthetic session controls. The full workload remains M0.

W0 selects PostgreSQL 18.6/Npgsql 10.0.3, RabbitMQ 4.4.0/Client 7.2.2 and Keycloak 26.8.1 with caching off. The planned workload uses 100 tenants, 100,000 stock rows and 100,000 initial orders at 100 requests per second. Warm HTTP p95 and p99 targets are 100 and 250 ms respectively. The gates require zero tenant leaks, lost acknowledged effects or duplicate reservations. Single-node broker results do not establish high availability.

- [ADR-0003](https://github.com/Cephalon-Labs/Cehpalon-Engine-Docs/blob/main/internal/adr/ADR-0003-multitenant-business-profile.md)
- [Full protocol and gates](https://github.com/Cephalon-Labs/Cehpalon-Engine-Docs/blob/main/internal/validation/business-workload.md)
- Engine task: [#15](https://github.com/Cephalon-Labs/Cehpalon-Engine/issues/15)

# token-service

Shared first-boot token service for claim and owner-token flows.

## Workspace layout

- `crates/domain-token` - pure domain types and rules
- `crates/data-token` - persistence adapter seam
- `crates/transport-rest` - REST DTO and handler seam
- `crates/apps/token-service` - runnable binary composition root

## Commands

```bash
cargo check --workspace
cargo test --workspace
```

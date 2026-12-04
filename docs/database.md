# Database Design

```mermaid
erDiagram
    RELEASES ||--o{ UPDATE_EVENTS : receives
    DEVICES ||--o{ UPDATE_EVENTS : reports

    RELEASES {
        int id PK
        varchar product
        varchar version
        json hw_revisions
        varchar min_from_version
        char64 sha256
        int size_bytes
        varchar signature
        text notes
        varchar status
        int rollout_percent
        varchar status_reason
        timestamptz created_at
    }
    DEVICES {
        int id PK
        varchar device_uid UK
        varchar product
        varchar hw_revision
        char64 token_hash
        varchar current_version
        timestamptz last_seen
        timestamptz created_at
    }
    UPDATE_EVENTS {
        int id PK
        int device_id FK
        int release_id FK
        varchar status
        varchar detail
        timestamptz ts
    }
```

| Constraint / index | Purpose |
|---|---|
| `uq_release_product_version` | One release per product/version |
| `ix_releases_product` | Release lookup per product on every device check |
| `devices.device_uid` unique | Device identity |
| `ix_events_release_status` | Release statistics and auto-halt counting |

Firmware binaries are **not** stored in the database. They live in the firmware volume
at `/data/firmware/<first two hex chars>/<sha256>.bin`, so identical images are stored once.

Back up the database **and** the firmware volume together.

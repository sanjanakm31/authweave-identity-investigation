# AuthWeave architecture

## System context

```mermaid
flowchart TB
    A[Windows EVTX / JSON / CSV] --> B[Upload API]
    B --> C[Parser and validator]
    C --> D[Canonical event model]
    D --> E[(PostgreSQL)]
    E --> F[Detection engine]
    E --> G[NetworkX graph builder]
    F --> H[Detections and case workflow]
    G --> I[Graph API]
    H --> J[FastAPI]
    I --> J
    J --> K[React + TypeScript]
    K --> L[Cytoscape.js]
    B --> M[Evidence artifact SHA-256]
    H --> N[Hash-linked audit log]
```

## Runtime components

- **FastAPI** owns authentication, authorization, validation and API contracts.
- **PostgreSQL** stores source artifacts, normalized events, ingestion batches, detections, investigations, users and audit entries.
- **Normalization service** maps source-specific fields into a canonical identity-event representation while retaining the original payload.
- **Detection service** evaluates deterministic temporal rules and persists idempotent findings using a content-derived fingerprint.
- **NetworkX** builds an in-memory multigraph from stored normalized events. Edges retain one or more source event IDs.
- **Celery + Redis** are optional for asynchronous detection execution. Without a broker URL, the web process executes the same detection service synchronously.
- **React** consumes the API; Cytoscape.js renders graph elements.

## Canonical event fields

| Field | Purpose |
|---|---|
| `event_uid` | SHA-256 identity for idempotent event insertion |
| `event_code` | Source event identifier, e.g. Windows 4624/4625 |
| `category` / `outcome` | Normalized classification |
| `occurred_at` | UTC timestamp |
| `actor_user` | Identity initiating the operation |
| `target_user` | Identity affected by the operation |
| `source_ip` | Source network address when present |
| `hostname` | Source/target endpoint recorded by the event |
| `logon_id` | Windows session correlation key when present |
| `group_name` | Group affected by membership activity |
| `raw_payload` | Original parsed event object for evidence review |
| `source_file_hash` | SHA-256 of the imported artifact |

## Graph semantics

The graph is a `MultiDiGraph` because multiple events can evidence the same relationship. Node types are `user`, `ip`, `device`, `session` and `group`. Edge types include `AUTHENTICATED_TO`, `ACCESSED_DEVICE`, `ESTABLISHED_SESSION`, `ON_DEVICE`, `CREATED_ACCOUNT`, `MEMBER_OF` and `MODIFIED_MEMBERSHIP`.

The graph is derived from available normalized fields. It must not invent an edge where a source event lacks the identity or session data needed to support the relationship. For Windows logon events 4624/4625, `TargetUserName` is the authenticated identity; `SubjectUserName` is often SYSTEM and is not used as the account being authenticated.

## Consistency model

- Database unique constraints enforce event and detection deduplication.
- Each upload stores an artifact digest and the original bytes; an analyst can download the retained bytes or recompute the SHA-256 digest.
- The event batch and artifact rows are committed with their events.
- Detection processing can be synchronous or queued. The detection service is idempotent so retried jobs do not duplicate findings.
- Investigation notes and status changes are audit logged. PostgreSQL append operations use a transaction-level advisory lock to serialize chain updates across API workers.

## Design trade-offs

NetworkX is sufficient for a portfolio dataset and provides a straightforward graph-analysis layer. The current API rebuilds graph output from recent persisted records on request; production-scale use should add graph materialization, incremental updates, pagination and graph-query limits. PostgreSQL remains the source of truth; a graph database is not required for this first release.

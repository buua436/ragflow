# Database change log

The Go migration runner stores the latest applied migration ID in `database_version`. Versioned migrations are registered from `internal/migration/vNNNNNN_*.go` and run in ascending order.

## Baseline execution order

For a database without an initialized `database_version` row, the runner creates the version table, applies the historical baseline, then records version `000000`. The SQL-server baseline runs in this order:

1. Run the legacy manual migrations before ORM schema convergence.
2. Migrate ingestion-log identity, deduplicate tenant memberships, and prepare `sync_logs.fetch_retry_set`.
3. Auto-migrate the registered data models.
4. Apply billing, conversation history, ingestion parser configuration, tenant model, permission, default-model, provider-index, and knowledge-compilation migrations.
5. Add and backfill DSL version bindings, resource user IDs, and legacy ingestion configuration. Then migrate agent session versions, clean up legacy license data, and clear superuser model-provider scope.
6. Apply connector identity and last-login-tenant migrations, migrate chat-channel conversations, seed system settings, create conversation list indexes, migrate ingestion task pipeline-log IDs, and seed canvas templates.
7. Apply numbered migrations after `000000` in ascending order. Record each version only after its migration succeeds.

For an initialized database, the runner applies connector identity schema updates and then only the numbered migrations greater than the latest recorded version. A desktop SQLite database uses its SQLite-specific schema baseline before the same versioned migration sequence.

## Version overview

| Version | Migration | Availability |
| --- | --- | --- |
| `000001` | Remove the legacy database version setting | Shared |
| `000002` | Preserve sync task identity in logs | Shared |
| `000003` | Create the dataset metadata field table | Shared |
| `000004` | Normalize MinerU parser configs | Shared |
| `000005` | Backfill dataset version schema and create write intent tables | EE implementation, OSS no-op |
| `000006` | Normalize image parser configs | Shared |
| `000007` | Record the documents a version's pages were built from | EE implementation, OSS no-op |
| `000008` | Normalize XiaomiOCR parser configs | Shared |
| `000009` | Add optional chat turn snapshots | Shared |
| `000010` | Record chat turn ownership and operation receipts | Shared |
| `000011` | Add the sync task fetch retry set | Shared |
| `000012` | Add the zero-copy source columns | Shared |
| `000013` | Backfill the mirrored document folder column | Shared |
| `000014` | Normalize role default model tenant scope and composite references | EE implementation, OSS no-op |
| `000015` | Normalize dataset model references | Shared |
| `000016` | Normalize legacy model configuration IDs | Shared |
| `000017` | Repair JSON model references with invalid backup IDs | Shared |

Migration `000017` repairs JSON model references that `000016` could not normalize because an existing backup value was not a string. It resolves the legacy composite reference using the exact model, instance, provider, tenant, and user scope. On a unique match, it updates the reference and the existing backup field. Unmatched or ambiguous values remain unchanged. It does not add database columns or JSON keys.

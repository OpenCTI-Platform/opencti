# Data sanity manager

The goal of the data sanity manager is to run periodic or on-demand operations to improve data consistency.

## Schedule and configuration

The [data sanity manager](../deployment/advanced/managers.md#data-sanity-manager) runs every 10 minutes by default. At each cycle, it runs the operations that never ran, and the operations requested with [`dataSanityOperationRequestRun`](#request-to-run-an-operation). An operation that already ran does not run again until it is requested.

| Parameter                                  | Environment variable                          | Default value         | Description                                                                 |
|:-------------------------------------------|:----------------------------------------------|:----------------------|:----------------------------------------------------------------------------|
| data_sanity_manager:enabled                | DATA_SANITY_MANAGER__ENABLED                  | `true`                | Enable/disable the data sanity manager                                      |
| data_sanity_manager:interval               | DATA_SANITY_MANAGER__INTERVAL                 | 600000                | Interval between two cycles of the manager (in ms)                          |
| data_sanity_manager:stale_running_threshold | DATA_SANITY_MANAGER__STALE_RUNNING_THRESHOLD | 86400000 (24 hours)   | Time after which a running operation is considered stale (in ms)            |
| data_sanity_manager:inferred_standard_id_requests_per_second | DATA_SANITY_MANAGER__INFERRED_STANDARD_ID_REQUESTS_PER_SECOND | 1000 | Maximum number of documents per second processed by [inferredRelationshipStandardId](#inferredrelationshipstandardid), `-1` for no limit |

## GraphQL API

There is no graphical interface yet: use the GraphQL queries below. Run them on the `/graphql` endpoint of the platform, for example from the [GraphQL playground](../development/api-usage.md) at `https://[your-opencti-instance]/public/graphql`. Every query and mutation requires the `Bypass all capabilities` capability (see [Users and Role Based Access Control](../administration/users.md#list-of-capabilities)).

### Estimate impacted data

Run a dry run to know how many elements an operation modifies, **without changing any data**. Use it before requesting an actual run.

```graphql
query DataSanityOperationDryRun($operation_name: String!) {
  dataSanityOperationDryRun(operation_name: $operation_name) {
    estimated_impact {
      key
      count
    }
  }
}
```

Variables:

```json
{
  "operation_name": "caseSensitiveDuplicatedId"
}
```

### Stop an execution that is stale

If the platform restarts while an operation is running, the operation stays marked as running. After 24 hours, the manager considers it stale and runs it again at its next cycle. To change this delay, set `data_sanity_manager:stale_running_threshold` (see [Schedule and configuration](#schedule-and-configuration)). To avoid this new run, stop the operation.
After that, you can start the operation again on demand with `dataSanityOperationRequestRun`.

```graphql
mutation DataSanityOperationStop($operation_name: String!) {
  dataSanityOperationStop(operation_name: $operation_name)
}
```

Variables:

```json
{
  "operation_name": "caseSensitiveDuplicatedId"
}
```

### Request to run an operation

Schedule an operation for the next manager cycle. Use it to trigger a `run_once` operation that already ran, or to relaunch an operation you stopped.

```graphql
mutation DataSanityOperationRequestRun($operation_name: String!) {
  dataSanityOperationRequestRun(operation_name: $operation_name)
}
```

Variables:

```json
{
  "operation_name": "caseSensitiveDuplicatedId"
}
```

## Operations

### caseSensitiveDuplicatedId

The `standard_id` resolver used to be case-sensitive, so entities whose only difference was letter
casing (for example the attack patterns `Phishing` and `phishing`) received two distinct identifiers
and coexisted as duplicates. Now that the resolver ignores case, those entities collide on the same
`standard_id`.

This operation recomputes the `standard_id` of every Attack Pattern and Course of Action, groups the
entities that now collide, and merges each group into a single entity.

!!! note

    A group that fails to merge is logged and skipped: one faulty group never aborts the whole run.
    Run [Estimate impacted data](#estimate-impacted-data) first to know how many groups are concerned.

### inferredRelationshipStandardId

The `standard_id` of a relationship is computed from its type, source, target, start time and stop
time. An inferred relationship could get the same `standard_id` as a direct relationship with the
same values, and loading that STIX ID then failed with `Id loading expect only one response`.
Inferred relationships and sightings now get a `standard_id` built from their internal ID, for
example `relationship--<internal_id>`, which cannot match a direct one.

This operation rewrites the `standard_id` of the inferred relationships and sightings created
before that change. It runs once, at the first manager cycle after the upgrade. It only modifies
documents in the inferred relationships index: entities, indicators included, are never read or
written.

The operation only processes the inferred relationships and sightings that still have a former
`standard_id`, at most `data_sanity_manager:inferred_standard_id_requests_per_second` documents
per second (see [Schedule and configuration](#schedule-and-configuration)): about 17 minutes per
million inferred relationships with the default value. Set it to `-1` to remove the limit. To
find these documents, each pass and each estimate reads the whole inferred relationships index
without limit: a few hundred milliseconds per 100,000 inferred relationships. The progress is
logged every minute.

When the rule engine updates a relationship during a pass, the operation runs another pass on the
relationships left, up to 3 passes in total. The operation is marked as failed if the rule engine
still updated relationships during the third pass, if some documents could not be updated, or if
its Elasticsearch or OpenSearch task fails, times out or is cancelled. It fails before writing
anything if the running engine tasks can't be listed completely (a node doesn't answer). Run it
again with [Request to run an operation](#request-to-run-an-operation). It then only processes
what is left.

!!! warning "While the operation runs"

    Listings that go through many inferred relationships page by page can miss some of them,
    because their STIX ID changes during the run: background tasks on inferred relationships, rule
    deactivations, and the deletion of an entity that has many inferred relationships. Avoid them
    until the operation is completed, and run it when the platform activity is low.

    [Stop an execution](#stop-an-execution-that-is-stale) does not cancel the Elasticsearch or
    OpenSearch task that rewrites the documents, and neither does a platform restart. A new run
    waits for that task to complete before it starts its own pass. To stop the rewrite itself,
    cancel the task (`GET _tasks?actions=*byquery&detailed=true` lists it).

    When you upgrade a cluster node by node, nodes still running the previous version keep
    creating inferred relationships with the former `standard_id`. Once every node is upgraded,
    run [Estimate impacted data](#estimate-impacted-data): if it finds documents, request a new run.

!!! warning "Consumers of inferences"

    The rewrite emits no stream event and does not change `updated_at`. A live stream consumer
    reading with `with-inferences`, or a TAXII collection that includes inferences, keeps the
    previous STIX ID of an inferred relationship until that relationship changes. Resynchronize
    these consumers after the operation, or match inferred relationships on the `id` of the
    OpenCTI extension (the internal ID, which does not change).

!!! note

    [Estimate impacted data](#estimate-impacted-data) counts the inferred relationships and
    sightings that still have a former `standard_id`. It returns 0 once the operation is completed.
    If a shard of the index fails to answer, the estimate fails instead of returning a lower count.
# Usage telemetry

The OpenCTI platform collects anonymous usage statistics related to its usage and sends them to Filigran. This data helps the development team understand how the platform is used and prioritize improvements.

!!! note "This is NOT observability telemetry"

    This page documents the **anonymous product analytics** sent to Filigran. If you are looking for **operational metrics** (API latency, request counts, error rates) to monitor your own deployment with Prometheus or an OTLP collector, see [Deployment > Telemetry](../deployment/telemetry.md).

!!! note "Confidentiality"

    The OpenCTI platform does not collect any information related to threat intelligence knowledge which remains strictly confidential. Also, the collection is strictly anonymous and personally identifiable information is NOT collected (including IP addresses).

All data collected is anonymized and aggregated to protect the privacy of individual users, in compliance with all privacy regulations.

## Purpose

The collected data is used for the following purposes:

- Improving the functionality and performance of the application.
- Analyzing user behavior to enhance user experience.
- Generating aggregated and anonymized statistics for internal and external reporting.

## How it works

The platform sends the metrics to the hostname `telemetry.filigran.io` using the OTLP protocol (over HTTPS). The format of the data is OpenTelemetry JSON.

The telemetry manager runs on one platform node of the cluster at a time. When it starts, it sends an empty request to `https://telemetry.filigran.io/v1/metrics` to check connectivity:

- If the endpoint answers with HTTP status 200, the platform pushes the metrics every 6 hours.
- If the endpoint cannot be reached or answers with any status other than 200 (for example in an air-gapped deployment or behind a blocking proxy), the platform sends nothing to Filigran. It does not check again until the telemetry manager restarts: when the platform restarts, or when another platform node takes over the telemetry manager.

In both cases, the platform also writes the metrics every 6 hours to the `telemetry` log files of the platform, so that they are included in support packages.

## Disable telemetry

Telemetry is enabled by default. To disable it, set `telemetry_manager:enabled` to `false` (environment variable `TELEMETRY_MANAGER__ENABLED=false`) on every platform node, then restart the platform.

With this setting, the telemetry manager does not start: the platform neither sends metrics to Filigran nor writes the `telemetry` log files.

The setting does not depend on the Enterprise Edition: telemetry runs, and can be disabled, the same way with or without an Enterprise Edition license.

## Collected metrics

Here is an exhaustive list of the collected metrics:

### Platform information

- The current platform version
- The platform unique identifier
- The platform creation date
- The number of nodes in the cluster
- The deployment tags, when configured by the operator (`telemetry_manager:tags` / `TELEMETRY_MANAGER__TAGS` - comma-separated freeform tags such as `saas,eu-west`, normalized to lowercase and sorted before export)

### Users and accounts

- The number of users (excluding service accounts)
- The number of service accounts
- The number of user logins (session-based, does not count token authentication)
- The number of users turned into service accounts
- The number of service accounts turned into users
- The number of clicks on Forgot Password
- The number of background tasks on User scope

### Enterprise Edition

- Enterprise Edition status (activated or not)

### Connectors

- The number of active connectors
- The number of connectors deployed via composer
- The active connectors broken down by catalog identity: for composer-managed connectors, the catalog contract slug (resolved from the deployed container image), or the image repository path with the registry hostname stripped when the image is not part of the catalog; for manually registered connectors, the registered connector name - together with the connector type and a managed/manual flag. No connector configuration and no registry hostname is ever collected.

### Drafts

- The number of active drafts
- The number of draft creations
- The number of draft validations
- The number of roles with capability in draft
- The number of times the capabilities in draft tab is loaded

### Workbenches

- The number of active workbenches
- The number of workbench uploads (creation and updates)
- The number of workbench to draft conversions
- The number of workbench validations

### Threat hunting

Counts only: no hunted value, query, source name, host or result content is ever collected.

- The number of hunts launched, completed and failed
- The number of hunts launched, broken down by entry point (`entity`, `picker`, `suggestion`, `rerun` or `api`) and trigger (`manual`, `schedule`, `agent` or `external`)
- The number of hunts where at least one value was seen
- The number of sightings and cases created from hunts
- The number of hunt suggestions shown
- The number of users who launched at least one hunt in the last 30 days

### Features usage

- The number of dissemination feature usages
- The number of NLQ feature usages
- The number of request access creations (RFI of request access type)
- The number of custom views created
- The number of custom views enabled
- The number of shared saved filters (i.e. saved filters shared with members other than the creator)
- The number of access restriction updates on shared saved filters

### AI features

All AI usage counters are backend-agnostic: the same counter is incremented whether the feature is served by the legacy backend or by XTM One, and no counter carries a legacy/XTM One dimension.

- The number of chatbot messages sent
- The number of AI Insights requests, broken down by cache state (`hit`, `miss`)
- The number of Ask AI queries, broken down by feature (`fix_spelling`, `make_shorter`, `make_longer`, `change_tone`, `summarize`, `explain`, `container_report`, `summarize_files`, `convert_files_to_stix`, `activity`, `forecast`, `history`, `container_summary`)
- The number of direct XTM One agent calls, broken down by channel (`direct`, `direct_files`)
- The number of playbook AI agent component runs
- Whether the built-in LLM configuration is enabled, with the provider type as dimension (`mistralai`, `openai`, `azureopenai`, `other`, or `none` when disabled)
- Whether XTM One is configured (URL and token)
- Whether the Filigran chatbot AI CGU has been accepted

### Product adoption

- The number of knowledge objects, broken down by a curated list of entity types (reports, groupings, notes, opinions, cases, tasks, feedbacks, indicators, malware, intrusion sets, threat actors, incidents), plus the total number of observables and the total number of relationships. No knowledge content is ever collected, only counts.
- The number of investigations
- The number of built-in ingesters, broken down by type (`rss`, `taxii`, `taxii-collection`, `csv`, `json`) and running state
- The number of OpenCTI-to-OpenCTI synchronizers
- The number of data sharing surfaces, broken down by type (`live_stream`, `feed`, `taxii_collection`, `public_dashboard`) and public (anonymous access) state
- The number of playbooks, broken down by running state
- The number of playbook executions started
- The number of activated inference rules
- The number of notification triggers, broken down by type (`live`, `digest`)
- The number of notifiers, broken down by connector (`email`, `webhook`, `ui`, `other`)
- The number of notifications sent, broken down by channel (`email`, `webhook`, `ui`)
- The number of export generations requested
- The number of objects processed by completed import works (ingestion volume proxy)
- The number of groups
- The number of roles
- The number of organizations
- Whether organization segregation is configured
- Whether the file indexing manager is running
- The number of indexed files
- Whether the platform is registered on XTM Hub
- The number of OpenAEV connectors linked to OpenCTI

### Email and notifications

- The number of emails sent from the platform
- The number of email templates created

### Form intakes

- The number of form intakes created
- The number of form intakes updated
- The number of form intakes deleted
- The number of form intakes submitted

### Custom fields

- The number of custom field definitions created
- The number of custom field definitions, broken down by attached entity type
- The number of custom field definitions, broken down by field type (`integer`, `decimal`, `string`, `markdown`, `boolean`, `date`, `select`, `multi_select`)
- The number of dashboards with at least one widget filtering on a custom field
- The number of saved filters filtering on a custom field

### Security and compliance

- The number of security coverages
- The number of security coverage results
- The number of 'has covered' relationships
- The number of PIRs
- The number of decay rules created

### Retention and activity

- Whether the history retention rule is active on the platform
- Whether the activity retention rule is active on the platform
- Whether activity is enabled on the platform (has activity listeners configured)

### SSO providers configuration

- Whether Local authentication strategy is enabled
- Whether OpenID Connect strategy is enabled
- Whether LDAP strategy is enabled
- Whether SAML strategy is enabled
- Whether Auth0 strategy is enabled
- Whether Certificate strategy is enabled
- Whether Header strategy is enabled
- Whether Facebook strategy is enabled
- Whether Google strategy is enabled
- Whether GitHub strategy is enabled

### Workflows

- The number of workflow definitions published
- The number of workflow definitions published, broken down by entity type (e.g. `report`) and scope (`global` or `request_access`), since the last telemetry export
- Whether a published workflow exists for each entity type that can hold one (1 or 0; a draft that was never published does not count), and the number of entity types with a published workflow
- The number of request-access workflow definitions published
- The number of request-access workflow migrations
- The number of access requests approved
- The number of access requests declined

### Configuration presets

- The number of configuration preset bundles exported

### Stream storage

- The current number of events held in the Redis live stream
- The current number of stream events offloaded to file storage (too large for Redis)

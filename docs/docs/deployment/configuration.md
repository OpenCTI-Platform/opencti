# Configuration

The purpose of this section is to learn how to configure OpenCTI to have it tailored for your production and development needs. It is possible to check all default parameters implemented in the platform in the [`default.json` file](https://github.com/OpenCTI-Platform/opencti/blob/master/opencti-platform/opencti-graphql/config/default.json).
 
Here are the configuration keys, for both containers (environment variables) and manual deployment.

!!! note "Parameters equivalence"
    
    The equivalent of a config variable in environment variables is the usage of a double underscores (`__`) for a level of config.

    For example:
    ```json
    "providers": {
      "ldap": {
        "strategy": "LdapStrategy"
      }
    }
    ```

    will become:
    ```bash
    PROVIDERS__LDAP__STRATEGY=LdapStrategy
    ```

    If you need to put a list of elements for the key, it must have a special formatting. Here is an example for redirect URIs for OpenID config:
    ```bash
    "PROVIDERS__OPENID__CONFIG__REDIRECT_URIS=[\"https://demo.opencti.io/auth/oic/callback\"]"
    ```

## Platform

### API & Frontend

#### Basic parameters

| Parameter                    | Environment variable           | Default value         | Description                                                                                                                                                                      |
|:-----------------------------|:-------------------------------|:----------------------|:---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| app:port                     | APP__PORT                      | 4000                  | Listen port of the application                                                                                                                                                   |
| app:base_path                | APP__BASE_PATH                 |                       | Specific URI (ie. /opencti)                                                                                                                                                      |
| app:base_url                 | APP__BASE_URL                  | http://localhost:4000 | Full URL of the platform (should include the `base_path` if any)                                                                                                                 |
| app:request_timeout          | APP__REQUEST_TIMEOUT           | 1200000               | Request timeout, in ms (default 20 minutes)                                                                                                                                      |
| app:keep_alive_timeout       | APP__KEEP_ALIVE_TIMEOUT        | 65000                 | Keep-alive timeout of idle HTTP(S) connections, in ms. Must be greater than the idle timeout of your load balancer / reverse proxy (AWS ALB defaults to 60s), otherwise the platform closes sockets the proxy still reuses and clients get intermittent 502. `0` disables the timeout. |
| app:session_timeout          | APP__SESSION_TIMEOUT           | 1200000               | Session timeout, in ms (default 20 minutes)                                                                                                                                      |
| app:session_idle_timeout     | APP__SESSION_IDLE_TIMEOUT      | 0                     | Idle timeout (locking the screen), in ms (default 0 minute - disabled)                                                                                                           |
| app:session_max_lifetime     | APP__SESSION_MAX_LIFETIME      | 0                     | Maximum lifetime of a session, in ms, counted from the login and not extended by activity (default 0 - disabled). When reached, the user must log in again. Any value that is not a whole number between 0 and 2147483647 (about 24.8 days) prevents the platform from starting |
| app:session_presence:grace_period | APP__SESSION_PRESENCE__GRACE_PERIOD | 30000                 | Time in ms between the closing of the last tab of a session and its logout, when [Logout when the last tab is closed](../administration/session-presence.md) is enabled                                                                                                         |
| app:session_presence:lease_ttl | APP__SESSION_PRESENCE__LEASE_TTL | 30000                 | Time in ms a tab connection is kept when its node stops reporting it (stopped or crashed node)                                                                                                                                                                                  |
| app:session_cookie           | APP__SESSION_COOKIE            | false                 | Use memory/session cookie instead of persistent one                                                                                                                              |
| app:admin:externally_managed | APP__ADMIN__EXTERNALLY_MANAGED | false                 | Completely remove the default admin user from the platform and never create it again                                                                                             |
| app:admin:email              | APP__ADMIN__EMAIL              | admin@opencti.io      | Default login email of the admin user                                                                                                                                            |
| app:admin:password           | APP__ADMIN__PASSWORD           | ChangeMe              | Default password of the admin user. Must be changed: `ChangeMe` is refused, and `changeme` in any other case is a default credential (see `app:credentials:secure_by_default`) |
| app:admin:token              | APP__ADMIN__TOKEN              | ChangeMe              | Default token (must be a valid UUIDv4)                                                                                                                                           |
| app:admin:secure_by_default  | APP__ADMIN__SECURE_BY_DEFAULT  | false                 | Check `app:admin:password` against the local password policy at startup (skipped when `app:admin:externally_managed` is `true`). The check follows the configured policy: with no policy set, every password matches. When `false`, a non-matching password logs a warning listing the failed rules; when `true`, the platform refuses to start, and a password policy change that the admin password does not match is refused. Disabled by default for now, it will be enabled by default in an upcoming version: set it to `true` to opt in |
| app:health_access_key        | APP__HEALTH_ACCESS_KEY         | ChangeMe              | Access key for the `/health` endpoint. Must be changed - will not respond to default value. Access with `/health?health_access_key=<your key>`. `changeme` in any other case is a default credential (see `app:credentials:secure_by_default`) |
| app:health_monitoring:dependency_check_interval | APP__HEALTH_MONITORING__DEPENDENCY_CHECK_INTERVAL | 30000 | Interval in milliseconds between two dependency checks (ElasticSearch/OpenSearch, S3/MinIO, RabbitMQ, Redis). The `/health` endpoint answers from the state collected by these checks. A check can take up to 15 seconds: if one is due while the previous one is still running, it is skipped and the running check's result is used. Outages are logged once rather than at every check, see [Telemetry](telemetry.md#dependency-outage-logs). |
| app:health_monitoring:usage_metrics_interval | APP__HEALTH_MONITORING__USAGE_METRICS_INTERVAL | 300000 | Interval in milliseconds between two collections of storage and ingestion usage metrics, collected by the `platform_usage_metrics_manager` (disabled by default, see `platform_usage_metrics_manager:enabled`) and shared across the cluster through Redis. Also the polling interval every node uses to adopt that shared value. Set to `0` to disable the collection.                                                 |
| app:liveness_port            | APP__LIVENESS_PORT             | null (disabled)       | Port for the [liveness probe](advanced/liveness-probe.md) HTTP server. Starts immediately on process launch, before platform initialization.                                     |
| app:auth_payload_body_size   | APP__AUTH_PAYLOAD_BODY_SIZE    |                       | Maximum payload body size for SSO/SAML. Controls the Express body-parser `limit` setting (defaults to 100kb). See https://expressjs.com/en/resources/middleware/body-parser.html |
| app:max_payload_body_size    | APP__MAX_PAYLOAD_BODY_SIZE     | 50mb, 10mb if `app:http:secure_by_default` | Maximum size of a JSON request body (GraphQL, TAXII, REST), also applied to the GraphQL multipart `operations` field. Connectors sending their bundles through the API (`CONNECTOR_QUEUE_PROTOCOL=api`) cannot send larger bundles. |
| app:max_upload_file_size     | APP__MAX_UPLOAD_FILE_SIZE      | 1gb                   | Maximum size of a file uploaded to the platform (files, imports, artifacts...). Accepts a byte count or a unit suffix (`kb`, `mb`, `gb`). A larger file is rejected. Lower it if your platform does not ingest large artifacts (malware samples). |
| app:max_upload_files         | APP__MAX_UPLOAD_FILES          | 20                    | Maximum number of files uploaded in a single request.                                                                                                                            |


#### Network and security

| Parameter                                           | Environment variable                                   | Default value                                                                                                                      | Description                                                                                                                                                                                                                |
|:----------------------------------------------------|:-------------------------------------------------------|:-----------------------------------------------------------------------------------------------------------------------------------|:---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| http_proxy                                          | HTTP_PROXY                                             |                                                                                                                                    | Proxy URL for HTTP connection (example: http://proxy:80080)                                                                                                                                                                |
| https_proxy                                         | HTTPS_PROXY                                            |                                                                                                                                    | Proxy URL for HTTPS connection (example: http://proxy:80080)                                                                                                                                                               |
| no_proxy                                            | NO_PROXY                                               |                                                                                                                                    | Comma separated list of hostnames for proxy exception (example: localhost,127.0.0.0/8,internal.opencti.io)                                                                                                                 |
| https_proxy_reject_unauthorized                     | HTTPS_PROXY_REJECT_UNAUTHORIZED                        | Inherits `tls:reject_unauthorized`                                                                                                 | Verify the certificate of the HTTPS proxy                                                                                                                                                                                  |
| tls:reject_unauthorized                             | TLS__REJECT_UNAUTHORIZED                               | false                                                                                                                              | Default TLS certificate verification for the outgoing connections of the platform: feeds and synchronizers, SMTP, RabbitMQ, HTTPS proxy, credentials provider, and Filigran services (XTM One chatbot and AI agents, XTM Hub, telemetry, connector catalog). Each specific `reject_unauthorized` / `ssl_verify` option overrides it when set. Also the default value of `smtp:require_tls`. Disabled by default for now, it will be enabled by default in an upcoming version: set it to `true` to opt in. Workers and connectors use their own option, see [Worker and connector](#worker-and-connector) |
| outbound_requests:block_internal_destinations       | OUTBOUND_REQUESTS__BLOCK_INTERNAL_DESTINATIONS         | false                                                                                                                              | Block the requests of ingestion feeds, webhooks and synchronizers to internal networks (loopback, private, link-local, unique local and reserved ranges, IPv4 and IPv6), except the destinations of `outbound_requests:allow_list`. When `false`, they are allowed and logged. Disabled by default for now, it will be enabled by default in an upcoming version: set it to `true` to opt in. See [Outbound requests to internal networks](#outbound-requests-to-internal-networks) |
| outbound_requests:allow_list                        | OUTBOUND_REQUESTS__ALLOW_LIST                          | Empty list []                                                                                                                      | Internal destinations still allowed when `outbound_requests:block_internal_destinations` is `true`: CIDR ranges, IP addresses and host names (underscores allowed), `*.` for a domain and its subdomains (example: `["10.0.0.0/8", "fd00::/8", "misp.internal", "*.corp.local"]`, or `10.0.0.0/8,misp.internal` as an environment variable). Checked at startup: an invalid entry stops the platform with an error |
| trust_proxy_addresses                               | TRUST_PROXY_ADDRESSES                                  | Empty list []                                                                                                                      | Reverse proxies whose `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` headers give the client IP address, protocol and host (Express `trust proxy`). The client IP address is used by the rate limit, the IP allow list and the audit logs. Entries are IP addresses, CIDR ranges or the `loopback`, `linklocal` and `uniquelocal` names. Loopback is always trusted, link-local and private addresses too unless `app:http:trust_only_listed_proxies` is `true`. In the environment variable, a comma-separated list (`10.0.0.5,10.1.0.0/16`). An invalid entry prevents the platform from starting. See [Client IP address behind a reverse proxy](advanced/security-configuration.md#client-ip-address-behind-a-reverse-proxy) |
| aws:proxy_enabled                                   | AWS__PROXY_ENABLED                                     | false                                                                                                                              | When enabled, routes all AWS SDK traffic (STS and S3) through the HTTP/HTTPS proxy above.                                                                                                                                  |
| app:https_cert:cookie_secure                        | APP__HTTPS_CERT__COOKIE_SECURE                         | false                                                                                                                              | Set the flag "secure" for session cookies                                                                                                                                                                                  |
| app:https_cert:ca                                   | APP__HTTPS_CERT__CA                                    | Empty list []                                                                                                                      | Certificate authority paths or content, only if the client uses a self-signed certificate                                                                                                                                  |
| app:https_cert:key                                  | APP__HTTPS_CERT__KEY                                   |                                                                                                                                    | Certificate key path or content                                                                                                                                                                                            |
| app:https_cert:crt                                  | APP__HTTPS_CERT__CRT                                   |                                                                                                                                    | Certificate crt path or content                                                                                                                                                                                            |
| app:https_cert:reject_unauthorized                  | APP__HTTPS_CERT__REJECT_UNAUTHORIZED                   |                                                                                                                                    | If not false, the server certificate is verified against the list of supplied CAs                                                                                                                                          |
| app:public_dashboard_authorized_domains             | APP__PUBLIC_DASHBOARD_AUTHORIZED_DOMAINS               | Empty string                                                                                                                       | List of domain name that can display public dashboard in an embedded iframe. Empty string means none, '*' means all                                                                                                        |
| app:http:secure_by_default                          | APP__HTTP__SECURE_BY_DEFAULT                           | false                                                                                                                              | Default of the HTTP protections: when `true`, unsecure (HTTP) resources are not allowed, the rate limit is 30000 requests per 60 seconds, the body size limit is 10mb, outgoing requests follow 5 redirects and only loopback and `trust_proxy_addresses` are trusted for the `X-Forwarded-*` headers. Each specific option overrides it when set. Disabled by default for now, it will be enabled by default in an upcoming version: set it to `true` to opt in |
| app:http:trust_only_listed_proxies                  | APP__HTTP__TRUST_ONLY_LISTED_PROXIES                   | Inherits `app:http:secure_by_default`                                                                                              | Trust the `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` headers only from loopback and `trust_proxy_addresses`. When `false`, they are also trusted from every link-local and private address, and a warning names each unlisted address whose headers are used, at most once per address per hour. Disabled by default for now, it will be enabled by default in an upcoming version: list your reverse proxies in `trust_proxy_addresses`, then set it to `true` to opt in |
| app:http:max_redirects                              | APP__HTTP__MAX_REDIRECTS                               | 21, 5 if `app:http:secure_by_default`                                                                                              | Maximum number of redirects followed by the outgoing requests of the platform HTTP client (feeds, synchronizers, notifiers...).                                                            |
| app:allow_unsecure_http_resources                   | APP__ALLOW_UNSECURE_HTTP_RESOURCES                     | Inherits the opposite of `app:http:secure_by_default`                                                                                           | When set to false, prevents the application from loading insecure (HTTP) resources (images, manifests, connections, objects). When explicitly set to false, the browser also upgrades the platform requests to HTTPS, so the platform must be served over HTTPS                                                                                               |
| app:credentials:secure_by_default                   | APP__CREDENTIALS__SECURE_BY_DEFAULT                    | false                                                                                                                              | Check of the default credentials at startup: `app:admin:password`, `app:health_access_key`, `rabbitmq:username`, `rabbitmq:password`, `minio:access_key`, `minio:secret_key`, `elasticsearch:url`, `elasticsearch:username`, `elasticsearch:password`, `redis:username`, `redis:password`, `redis:sentinel_username` and `redis:sentinel_password`. The known defaults are `changeme` in any case, plus `guest` for RabbitMQ, `minioadmin` for MinIO, `elastic`/`admin` user names and `admin` password for Elasticsearch/OpenSearch, and the `default` user name for Redis. A default user name or access key only counts with a default password or secret key. The MinIO keys are not checked with `minio:use_aws_role`, and are checked once resolved with a remote credentials provider, which falls back to the configured keys when it fails. The Elasticsearch user and password are read from `elasticsearch:url` when it holds both, and are not checked with AWS SigV4 (`opensearch:region`), or with `elasticsearch:api_key` unless `elasticsearch:engine_client` is `opensearch`. The Redis Sentinel credentials are only checked in `sentinel` mode. The Elasticsearch and Redis settings targeted by a supported remote credentials provider are not checked. When `false`, a warning names the settings to change, never their values. When `true`, the platform refuses to start. Disabled by default for now, it will be enabled by default in an upcoming version: set it to `true` to opt in |
| app:authentication:secure_by_default                | APP__AUTHENTICATION__SECURE_BY_DEFAULT                 | false                                                                                                                              | Refusal of API Basic authentication for the accounts that two-factor authentication applies to: the accounts that enabled it, or every account when two-factor authentication is mandatory on the platform (`Bypass all capabilities` and the built-in admin included). When `false`, the request is accepted and a warning names the account (its id only) at most once per hour. When `true`, the request is refused before its password is checked, and is not counted as a failed login attempt: it must use an API token. Disabled by default for now, it will be enabled by default in an upcoming version: set it to `true` to opt in |
| app:data_sharing:secure_by_default                  | APP__DATA_SHARING__SECURE_BY_DEFAULT                   | false                                                                                                                              | Public CSV feeds, TAXII collections and live streams without a public user (created before the public user setting). When `false`, they are served with full access to the platform data, ignoring markings and organizations. When `true`, they are refused (HTTP 403) until an administrator configures a public user on them. In both cases, a warning lists them at startup, and each one is logged when requested (once an hour per node). Disabled by default for now, it will be enabled by default in an upcoming version: set it to `true` to opt in |
| app:graphql:secure_by_default                       | APP__GRAPHQL__SECURE_BY_DEFAULT                        | false                                                                                                                              | Default of the GraphQL protections. When `true`: GraphQL armor is enabled (so suggestions are removed from error messages), the playground and the introspection are disabled (`__type` queries included), the WebSocket endpoint only accepts subscriptions, and the CSRF prevention is enabled. Each specific option overrides it when set. Disabled by default for now, it will be enabled by default in an upcoming version: set it to `true` to opt in |
| app:graphql:show_error_details                      | APP__GRAPHQL__SHOW_ERROR_DETAILS                       | true                                                                                                                               | Send the details of the platform errors in the GraphQL responses, on the HTTP and WebSocket endpoints. Every GraphQL error carries a `request_id`, also written in the platform log line of the error. When `false`, a platform failure (database, search engine, filesystem, unknown error) only answers its code, a generic message and this `request_id`. The errors written for the caller (authentication, access, query validation, not found, business rules) keep their message and data. Connectors and workers then also receive the generic message for these errors, with the `request_id` in the work error |
| app:graphql:csrf_prevention:enabled                 | APP__GRAPHQL__CSRF_PREVENTION__ENABLED                 | Inherits `app:graphql:secure_by_default`                                                                                           | Refuse the requests to the GraphQL HTTP endpoint that a web browser can send cross-site without a CORS preflight (requests without a `Content-Type`, or with `multipart/form-data`, `text/plain` or `application/x-www-form-urlencoded`), unless they carry the `apollo-require-preflight` or `x-apollo-operation-name` header. Refused uploads get an HTTP 400: connectors and scripts must use the `pycti` of this version or later, or send the header themselves. It does not apply to the WebSocket endpoint. Set it to `false` to keep the previous behavior, for example when `app:graphql:secure_by_default` is `true` and some connectors still use an older `pycti`. See [Upload a file](../reference/api.md#upload-a-file)                                                                                                                                                                                                                                                                                                                                                |
| app:graphql:armor_protection:disabled               | APP__GRAPHQL__ARMOR_PROTECTION__DISABLED               | Inherits the opposite of `app:graphql:secure_by_default`                                                                           | Disable GraphQL armor protection. It applies to the HTTP and WebSocket endpoints                                                                                                                                           |
| app:graphql:armor_protection:max_depth              | APP__GRAPHQL__ARMOR_PROTECTION__MAX_DEPTH              | 20                                                                                                                                 | GraphQL armor protection max depth in queries                                                                                                                                                                              |
| app:graphql:armor_protection:max_directives         | APP__GRAPHQL__ARMOR_PROTECTION__MAX_DIRECTIVES         | 20                                                                                                                                 | GraphQL armor protection max directives in queries                                                                                                                                                                         |
| app:graphql:armor_protection:max_tokens             | APP__GRAPHQL__ARMOR_PROTECTION__MAX_TOKENS             | 100000                                                                                                                             | GraphQL armor protection max tokens                                                                                                                                                                                        |
| app:graphql:armor_protection:cost_limit             | APP__GRAPHQL__ARMOR_PROTECTION__COST_LIMIT             | 50000000                                                                                                                           | GraphQL armor protection cost limit                                                                                                                                                                                        |
| app:graphql:armor_protection:block_field_suggestion | APP__GRAPHQL__ARMOR_PROTECTION__BLOCK_FIELD_SUGGESTION | true                                                                                                                               | GraphQL armor protection, remove the suggestions (fields, arguments, types, enum values) from the error messages. Only when GraphQL armor is enabled                                                                       |
| app:graphql:batching_protection:query_default       | APP__GRAPHQL__BATCHING_PROTECTION__QUERY_DEFAULT       | 2                                                                                                                                  | Maximum number of calls of the same query field in a request, through aliases                                                                                                                                              |
| app:graphql:batching_protection:query_subtypes      | APP__GRAPHQL__BATCHING_PROTECTION__QUERY_SUBTYPES      | 4                                                                                                                                  | Maximum number of calls of the `subTypes` query field in a request, through aliases                                                                                                                                        |
| app:graphql:batching_protection:mutation_default    | APP__GRAPHQL__BATCHING_PROTECTION__MUTATION_DEFAULT    | 1                                                                                                                                  | Maximum number of calls of the same mutation in a request, through aliases. The `token` mutation is always limited to 1                                                                                                    |
| app:graphql:ws:max_subscriptions_per_socket         | APP__GRAPHQL__WS__MAX_SUBSCRIPTIONS_PER_SOCKET         | 500                                                                                                                                | Maximum number of subscriptions of one WebSocket connection, the subscriptions still starting included. Past it, a new subscription fails with the `TOO_MANY_SUBSCRIPTIONS` error and the connection stays open. Must be a positive integer, any other value keeps the default |
| app:graphql:ws:max_pending_subscribe_per_socket     | APP__GRAPHQL__WS__MAX_PENDING_SUBSCRIBE_PER_SOCKET     | 100                                                                                                                                | Maximum number of subscriptions of one WebSocket connection that are still starting (authentication and validation). Past it, a new subscription fails with the `TOO_MANY_SUBSCRIPTIONS` error and the connection stays open. Must be a positive integer, any other value keeps the default |
| app:graphql:ws:session_check_ttl                    | APP__GRAPHQL__WS__SESSION_CHECK_TTL                    | 5000                                                                                                                               | Time, in ms, a WebSocket trusts the session it was opened with before checking again that it still exists. The session is read once when the socket connects. Each subscription then only checks that the session was not ended since (logout, killed by an administrator, expired), at most once in this time per socket. When it was, the socket is closed and the client does not reconnect. 0 checks at every subscription; a negative or invalid value falls back to 5000 |
| app:encryption_key                                  | APP__ENCRYPTION_KEY                                    | no default value                                                                                                                   | Encryption key used by platform cryptographic usage. Must be securely generated with `openssl rand -base64 32`                                                                                                             |
| app:rate_protection:max_requests                    | APP__RATE_PROTECTION__MAX_REQUESTS                     | 10000, 30000 if `app:http:secure_by_default`                                                                                       | Maximum of request allow per IP and per window duration, 0 will deny all                                                                                                                                                   |
| app:rate_protection:time_window                     | APP__RATE_PROTECTION__TIME_WINDOW                      | 1, 60 if `app:http:secure_by_default`                                                                                              | Time window for rate protection in seconds                                                                                                                                                                                 |
| app:rate_protection:ip_skip_list                    | APP__RATE_PROTECTION__IP_SKIP_LIST                     | []                                                                                                                                 | JSON array of IP strings allowed to bypass the rate protection                                                                                                                                                             |
| app:rate_protection:ip_skip_ranges                  | APP__RATE_PROTECTION__IP_SKIP_RANGES                   | []                                                                                                                                 | JSON array of CIDR ranges (e.g. `["192.168.0.0/16", "10.0.0.0/8"]`) allowed to bypass the rate protection                                                                                                                  |
| app:rate_protection:user_agent_skip_prefixes        | APP__RATE_PROTECTION__USER_AGENT_SKIP_PREFIXES         | []                                                                                                                                 | JSON array of User-Agent prefixes (e.g. `["Mozilla"]`). Requests whose User-Agent starts with any prefix are not rate limited (case-insensitive)                                                                           |
| app:password_change:max_attempts                    | APP__PASSWORD_CHANGE__MAX_ATTEMPTS                     | 5                                                                                                                                  | Password changes each submitter can make on an account per window, while [password rotation](../administration/authentication-via-ui.md#password-rotation) is enabled. Must be a positive integer, otherwise the default applies |
| app:password_change:window_seconds                  | APP__PASSWORD_CHANGE__WINDOW_SECONDS                   | 900                                                                                                                                | Window of the password change limit, in seconds, starting with the first counted change. Must be a positive integer, otherwise the default applies |

##### Outbound requests to internal networks

Ingestion feeds (CSV, JSON, RSS, TAXII), webhooks and synchronizers send requests to destinations configured by users. To prevent them from reaching the internal network of the platform (server-side request forgery), the platform checks the destination of every request, including each redirect:

- the host name is resolved, every resolved address is checked, and the platform only connects to the allowed addresses. A host name that resolves to several addresses (IPv4 and IPv6) is blocked only when none of them is allowed: allow-list the host name, or an address of each family it uses;
- an address is internal when it is not a global unicast address: loopback, private, link-local, unique local, carrier-grade NAT, multicast, documentation and other reserved ranges, IPv4 and IPv6, including the IPv4-mapped and NAT64 forms;
- behind a proxy (`http_proxy`, `https_proxy`), the destination is resolved and checked before the request is sent to the proxy, and every resolved address must be allowed. This check is best effort: the proxy resolves the host name again, and a host name that the platform cannot resolve is not checked and left to the proxy, with a warning, even when internal destinations are blocked. Restrict the internal destinations on the proxy as well.

The internal services configured by the administrator are not checked: RabbitMQ management, XTM Hub, XTM One, telemetry, credentials provider and connector catalog. The `app:uri_deny_list` patterns still apply as an additional filter.

When `outbound_requests:block_internal_destinations` is `true`, a request to an internal destination that is not in `outbound_requests:allow_list` fails with an error that names the feature, the host name and the allow list, and a warning logs the resolved address. When it is `false` (default for now), the request is allowed, and a warning names the feature, the host name and the address. Each destination is logged once per feature, and again after a large number of distinct destinations. A warning at startup reminds that the protection is not enabled.

To prepare for the upcoming version that blocks internal destinations by default:

1. Look for `Outbound request to an internal destination` in the platform logs, and list the destinations your feeds, webhooks and synchronizers need.
2. Add them to `outbound_requests:allow_list`, preferably by host name or by the narrowest CIDR range.
3. Set `outbound_requests:block_internal_destinations` to `true`, and check that your feeds, webhooks and synchronizers still work.

!!! warning "Allow list"

    Every user who can create a feed, a webhook or a synchronizer can reach the destinations of the allow list. Only add the internal services that need to be reached.

#### Logging

##### Errors

| Parameter                         | Environment variable                | Default value                                                                            | Description                                                        |
|:----------------------------------|:------------------------------------|:-----------------------------------------------------------------------------------------|:-------------------------------------------------------------------|
| app:app_logs:logs_level           | APP__APP_LOGS__LOGS_LEVEL           | info                                                                                     | The application log level                                          |
| app:app_logs:logs_files           | APP__APP_LOGS__LOGS_FILES           | `true`                                                                                   | If application logs is logged into files                           |
| app:app_logs:logs_console         | APP__APP_LOGS__LOGS_CONSOLE         | `true`                                                                                   | If application logs is logged to console (useful for containers)   |
| app:app_logs:logs_console_format  | APP__APP_LOGS__LOGS_CONSOLE_FORMAT  | `json` (`pretty` in development from a terminal)                                         | Console logs format: `json`, or `pretty` for a colored human-readable output |
| app:app_logs:logs_max_files       | APP__APP_LOGS__LOGS_MAX_FILES       | 7                                                                                        | Maximum number of daily files in logs                              |
| app:app_logs:logs_directory       | APP__APP_LOGS__LOGS_DIRECTORY       | ./logs                                                                                   | File logs directory                                                |
| app:app_logs:logs_redacted_inputs | APP__APP_LOGS__LOGS_REDACTED_INPUTS | `["password","secret","token","api_tokens","authentication_value","enterprise_license"]` | List of GraphQL input fields to redact from logs (e.g. `password`) |

##### Audit

| Parameter                            | Environment variable                   | Default value                       | Description                                                |
|:-------------------------------------|:---------------------------------------|:------------------------------------|:-----------------------------------------------------------|
| app:audit_logs:logs_files            | APP__AUDIT_LOGS__LOGS_FILES            | `true`                              | If audit logs is logged into files                         |
| app:audit_logs:logs_console          | APP__AUDIT_LOGS__LOGS_CONSOLE          | `true`                              | If audit logs is logged to console (useful for containers) |
| app:audit_logs:logs_console_format   | APP__AUDIT_LOGS__LOGS_CONSOLE_FORMAT   | `json` (`pretty` in development from a terminal) | Console logs format: `json`, or `pretty` for a colored human-readable output |
| app:audit_logs:logs_max_files        | APP__AUDIT_LOGS__LOGS_MAX_FILES        | 7                                   | Maximum number of daily files in logs                      |
| app:audit_logs:logs_directory        | APP__AUDIT_LOGS__LOGS_DIRECTORY        | ./logs                              | Audit logs directory                                       |
| app:audit_logs:trace_request_headers | APP__AUDIT_LOGS__TRACE_REQUEST_HEADERS | `["user-agent", "x-forwarded-for"]` | List of HTTP headers to include in audit logs              |

#### Telemetry

| Parameter                                      | Environment variable                              | Default value | Description                                                                                                    |
|:-----------------------------------------------|:--------------------------------------------------|:--------------|:---------------------------------------------------------------------------------------------------------------|
| app:telemetry:metrics:enabled                  | APP__TELEMETRY__METRICS__ENABLED                  | `false`       | Enable the metrics collection                                                                                  |
| app:telemetry:metrics:exporter_otlp            | APP__TELEMETRY__METRICS__EXPORTER_OTLP            |               | Port to expose the OTLP endpoint                                                                               |
| app:telemetry:metrics:exporter_prometheus      | APP__TELEMETRY__METRICS__EXPORTER_PROMETHEUS      | 14269         | Port to expose the Prometheus endpoint                                                                         |
| app:telemetry:metrics:exporter_prometheus_host | APP__TELEMETRY__METRICS__EXPORTER_PROMETHEUS_HOST | `0.0.0.0`     | IPv4 address the Prometheus endpoint listens on (`127.0.0.1` keeps it local); IPv6 addresses are not supported |

For a detailed list of exposed metrics, please refer to the [Telemetry](../deployment/telemetry.md) page.


#### Maps & references

| Parameter                 | Environment variable       | Default value                 | Description                                                      |
|:--------------------------|:---------------------------|:------------------------------|:----------------------------------------|
| app:map_bundled_file_path | APP__MAP_BUNDLED_FILE_PATH | `./static/maps/world.pmtiles` | Path to the bundled PMTiles file on disk |
| app:map_countries_bundled_file_path | APP__MAP_COUNTRIES_BUNDLED_FILE_PATH | `./static/maps/countries.json` | Path to the bundled country boundaries GeoJSON file on disk |
| app:reference_attachment  | APP__REFERENCE_ATTACHMENT  | `false`                       | External reference mandatory attachment                          |

#### Functional customization

| Parameter                                                                    | Environment variable                                           | Default value | Description                                                                                                              |
|:-----------------------------------------------------------------------------|:---------------------------------------------------------------|:--------------|:-------------------------------------------------------------------------------------------------------------------------|
| app:artifact_zip_password                                                    | APP__ARTIFACT_ZIP_PASSWORD                                     | infected      | Artifact encrypted archive default password                                                                              |
| app:artifact_zip_max_extracted_size                                          | APP__ARTIFACT_ZIP_MAX_EXTRACTED_SIZE                           | 104857600     | Maximum extracted size (in bytes) of an archive uploaded as artifact. Above this size, the archive is imported as is     |
| app:trash:enabled                                                            | APP__TRASH__ENABLED                                            | `true`        | Enable or disable the trash system. If disabled, the trash manager will also be disabled                                 |
| app:bootstrap_wizard:enabled                                                 | APP__BOOTSTRAP_WIZARD__ENABLED                                 | `true`        | Open the quick start wizard at the first login on a new platform. Disabling it only stops the automatic opening          |
| relations_deduplication:past_days                                            | RELATIONS_DEDUPLICATION__PAST_DAYS                             | 30            | De-duplicate relations based on `start_time` and `stop_time` - *n* days, or an ISO 8601 duration (ex. `PT30M`, see [deduplication](../usage/deduplication.md#relationships)) |
| relations_deduplication:next_days                                            | RELATIONS_DEDUPLICATION__NEXT_DAYS                             | 30            | De-duplicate relations based on `start_time` and `stop_time` + *n* days, or an ISO 8601 duration (ex. `PT30M`, see [deduplication](../usage/deduplication.md#relationships)) |
| relations_deduplication:created_by_based                                     | RELATIONS_DEDUPLICATION__CREATED_BY_BASED                      | `false`       | Take into account the author to duplicate even if `stat_time` / `stop_time` are matching                                 |
| relations_deduplication:types_overrides:*relationship_type*:past_days        | RELATIONS_DEDUPLICATION__TYPES_OVERRIDES__*RELATIONSHIP_TYPE*__PAST_DAYS        |               | Override the past days or duration for a specific type of relationship (ex. *stix-sighting-relationship*) |
| relations_deduplication:types_overrides:*relationship_type*:next_days        | RELATIONS_DEDUPLICATION__TYPES_OVERRIDES__*RELATIONSHIP_TYPE*__NEXT_DAYS        |               | Override the next days or duration for a specific type of relationship (ex. *stix-sighting-relationship*) |
| relations_deduplication:types_overrides:*relationship_type*:created_by_based | RELATIONS_DEDUPLICATION__TYPES_OVERRIDES__*RELATIONSHIP_TYPE*__CREATED_BY_BASED |               | Override the author duplication for a specific type of relationship (ex. *targets*)                     |
| app:trash:enabled                                                            | APP__TRASH__ENABLED                                            | `true`        | Enable or disable the trash system. If disabled, the trash manager will also be disabled                                 |
| app:validation_mode                                                          | APP__VALIDATION_MODE                                           | `draft`       | Can either be `workbench` or `draft` depending on the validation mode to be used for automatic imports                   |
| app:authentication:force_local                                               | APP__AUTHENTICATION__FORCE_LOCAL                               | `false`       | Use this variable to force the enablement of your local authentication policy even if disabled in UI                     | 
| app:authentication:force_env                                                 | APP__AUTHENTICATION__FORCE_ENV                                 | `false`       | Use this variable to force the usage of variables to log in. This will prevent any edition of Authentication via UI too. |

#### Technical customization

| Parameter                                           | Environment variable                                     | Default value | Description                                                                 |
|:----------------------------------------------------|:---------------------------------------------------------|:--------------|:----------------------------------------------------------------------------|
| app:graphql:playground:enabled                      | APP__GRAPHQL__PLAYGROUND__ENABLED                        | Inherits the opposite of `app:graphql:secure_by_default` | Enable the playground on /public/graphql. Always disabled when `app:enabled_ui` is `false` |
| app:graphql:playground:force_disabled_introspection | APP__GRAPHQL__PLAYGROUND__FORCE_DISABLED_INTROSPECTION   | `true`        | Disable the introspection (`__schema`). When `false`, authenticated users can use it. Always disabled when the playground is disabled. `__type` queries follow this option only when `app:graphql:secure_by_default` is `true`. Otherwise, authenticated users can always use them |
| app:concurrency:retry_count                         | APP__CONCURRENCY__RETRY_COUNT                            | 200           | Number of try to get the lock to work an element (create/update/merge, ...) |
| app:concurrency:retry_delay                         | APP__CONCURRENCY__RETRY_DELAY                            | 100           | Delay between 2 lock retry (in milliseconds)                                |
| app:concurrency:retry_jitter                        | APP__CONCURRENCY__RETRY_JITTER                           | 50            | Random jitter to prevent concurrent retry  (in milliseconds)                |
| app:concurrency:max_ttl                             | APP__CONCURRENCY__MAX_TTL                                | 30000         | Global maximum time for lock retry (in milliseconds)                        |

### Dependencies

#### XTM Suite

| Parameter                           | Environment variable             | Default value           | Description                                                                                                  |
|:------------------------------------|:---------------------------------|:------------------------|:-------------------------------------------------------------------------------------------------------------|
| xtm:openaev_url                     | XTM__OPENAEV_URL                 |                         | OpenAEV URL                                                                                                  |
| xtm:openaev_api_url                 | XTM__OPENAEV_API_URL             |                         | If sets, overrides the API base URL used for the OpenAEV integration                                         |
| xtm:openaev_disable_display         | XTM__OPENAEV_DISABLE_DISPLAY     | false                   | Disable OpenAEV posture in the UI                                                                            |
| xtm:openaev_tenant_id               | XTM__OPENAEV_TENANT_ID           |                         | OpenAEV tenant the counterpart lookups target. Empty: OpenAEV's default tenant (single-tenant OpenAEV)       |
| xtm:opencrq_url                     | XTM__OPENCRQ_URL                 |                         | OpenCRQ URL. When set, the OpenCRQ entry of the product switcher opens this instance instead of filigran.io  |
| xtm:opencrq_api_url                 | XTM__OPENCRQ_API_URL             |                         | If set, overrides the tRPC base URL used for the OpenCRQ counterpart lookups (default: `{opencrq_url}/trpc`)  |
| xtm:opencrq_token                   | XTM__OPENCRQ_TOKEN               |                         | OpenCRQ service-account token for the counterpart lookups. Facts are read as the user only through XTM One |
| xtm:opengrc_url                     | XTM__OPENGRC_URL                 |                         | Deprecated: former name of `XTM__OPENCRQ_URL`, read only when `XTM__OPENCRQ_URL` is not set                  |
| xtm:opengrc_token                   | XTM__OPENGRC_TOKEN               |                         | Deprecated: OpenGRC is the former name of OpenCRQ                                                            |
| xtm:xtmhub_url                      | XTM__XTMHUB_URL                  | https://hub.filigran.io | XTM Hub URL. If set to an empty string, integration of XTM Hub features into OpenCTI will be removed from UI |
| xtm:xtm_one_url                     | XTM__XTM_ONE_URL                 | https://common.xtm1.filigran.io | XTM One URL, as reachable from OpenCTI (an internal address such as `http://xtm-one:4000` in Docker works) |
| xtm:xtm_one_token                   | XTM__XTM_ONE_TOKEN               |                         | XTM One registration token. With the URL, the platform registers with XTM One every 5 minutes                |

!!! note "The XTM emblem: counterparts in the other products (feature flag `XTM_COUNTERPARTS`)"

    Behind the dedicated feature flag `XTM_COUNTERPARTS`, off by default (add it to `app:enabled_dev_features`), the header of an object shows one XTM emblem: purple when XTM One, OpenAEV or OpenCRQ holds the object, grey otherwise. Its click opens a surface with one section per product (found, not found, unavailable, and not connected for the users who can configure the platform) and a button to open the object there. While the flag is off, OpenCTI sends no counterpart call to any product. Each product is optional and backward compatible: a product version without the counterpart lookup answers 404 and is simply not listed.

    | Product | Route OpenCTI calls | Minimum version |
    |:--------|:--------------------|:----------------|
    | XTM One | `POST /api/v1/inventory/assets/lookup` | the first release serving that route |
    | OpenAEV | `POST /api/tenants/{tenant}/xtm/objects/{kind}`, behind OpenAEV's own counterparts feature flag | the first release serving that route with its flag on |
    | OpenCRQ | the `xtm` tRPC lookup, behind OpenCRQ's own counterparts feature flag | the first release serving that lookup with its flag on |

!!! note "XTM One reached on an internal URL"

    OpenCTI signs the requests of its users to XTM One, and verifies the requests XTM One sends back, with short-lived tokens. When `XTM__XTM_ONE_URL` is an internal address, OpenCTI reads XTM One's public identity (its `BASE_URL`) from `/xtm/auth/metadata` on that address and fetches XTM One's signing keys there too, so the two URLs may differ. The links that open XTM One in the browser (Ask Ariane, the CTEM Command Center, the MCP card of the profile) use that public identity as well. On the XTM One side, set `OPENCTI_API_URL` to the address XTM One reaches OpenCTI on. `APP__BASE_URL` stays the public URL of OpenCTI: it is the identity XTM One trusts.

!!! note "Enterprise Edition granted through XTM One"

    When the Filigran license installed on XTM One covers this platform (its identifier, or `global`), XTM One returns that Filigran-signed license with every registration. OpenCTI then runs in full Enterprise Edition, exactly as with an OpenCTI license, but only when the Filigran license verifies against the XTM certificate authority embedded in OpenCTI and its dates are valid (90 days of grace after expiration, none for trial and ci licenses). It is checked again at every registration, every 5 minutes, and the platform returns to the Community Edition as soon as the license no longer grants it. The `ee_enabled` flag of the registration answer is never trusted on its own.

    The **Settings > Filigran Experience** page shows where the Enterprise Edition comes from: the license source (OpenCTI license, Filigran license, or Filigran license (through XTM One)), the customer, the type and the dates of that license. An OpenCTI license takes precedence when both are valid, and is not affected by the Filigran license. As for OpenCTI licenses, an LTS platform only accepts an `lts` or `ci` Filigran license.

    This requires an XTM One release returning the license at registration ([XTM One #3831](https://github.com/XTM-One-Platform/xtm-one/pull/3831)). **Upgrade XTM One first, then OpenCTI.** Against an older XTM One, the Filigran license grants nothing and OpenCTI logs a warning asking for the XTM One upgrade.
 

#### ElasticSearch

| Parameter                             | Environment variable                    | Default value         | Description                                                                                                                                                                                                                                                            |
|:--------------------------------------|:----------------------------------------|:----------------------|:-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| elasticsearch:engine_client           | ELASTICSEARCH__ENGINE_CLIENT            | auto                  | Search engine client: `auto`, `elasticsearch8`, `elasticsearch9` or `opensearch`. With `auto`, the platform reads the server (`GET /` on the first URL) at startup and picks the matching client: Elasticsearch 9 and later get the 9.x client, other Elasticsearch versions the 8.x client, OpenSearch the OpenSearch client. Force a client only when the server cannot be read (a proxy or an account that cannot access `GET /`); a forced client is trusted as is. Replaces `engine_selector` and `engine_check`, which are now ignored. |
| elasticsearch:url                     | ELASTICSEARCH__URL                      | http://localhost:9200 | URL(s) of the ElasticSearch (supports http://user:pass@localhost:9200 and list of URLs). The user and password of the first URL holding both are used over `elasticsearch:username` and `elasticsearch:password`: `changeme` and `admin` are default passwords (see `app:credentials:secure_by_default`). Not checked with AWS SigV4 (`opensearch:region`), or with `elasticsearch:api_key` unless `elasticsearch:engine_client` is `opensearch` (the OpenSearch client has no API key support) |
| elasticsearch:username                | ELASTICSEARCH__USERNAME                 |                       | Username can be put in the URL or with this parameter. `changeme`, `elastic` and `admin` are default credentials with a default password (see `app:credentials:secure_by_default`), not checked when targeted by a supported remote credentials provider. Not checked with AWS SigV4 (`opensearch:region`), or with `elasticsearch:api_key` unless `elasticsearch:engine_client` is `opensearch` (the OpenSearch client has no API key support) |
| elasticsearch:password                | ELASTICSEARCH__PASSWORD                 |                       | Password can be put in the URL or with this parameter. `changeme` and `admin` are default credentials (see `app:credentials:secure_by_default`), not checked when targeted by a supported remote credentials provider. Not checked with AWS SigV4 (`opensearch:region`), or with `elasticsearch:api_key` unless `elasticsearch:engine_client` is `opensearch` (the OpenSearch client has no API key support) |
| elasticsearch:api_key                 | ELASTICSEARCH__API_KEY                  |                       | API key for ElasticSearch token auth                                                                                                                                                                                                                                   |
| elasticsearch:index_prefix            | ELASTICSEARCH__INDEX_PREFIX             | opencti               | Prefix for the indices                                                                                                                                                                                                                                                 |
| elasticsearch:ssl:reject_unauthorized | ELASTICSEARCH__SSL__REJECT_UNAUTHORIZED | `true`                | Enable TLS certificate check                                                                                                                                                                                                                                           |
| elasticsearch:ssl:ca                  | ELASTICSEARCH__SSL__CA                  |                       | Custom certificate path or content                                                                                                                                                                                                                                     |
| elasticsearch:search_wildcard_prefix  | ELASTICSEARCH__SEARCH_WILDCARD_PREFIX   | `false`               | Search includes words with automatic fuzzy comparison                                                                                                                                                                                                                  |
| elasticsearch:search_fuzzy            | ELASTICSEARCH__SEARCH_FUZZY             | `false`               | Search will include words not starting with the search keyword                                                                                                                                                                                                         |
| opensearch:region                     | OPENSEARCH__REGION                      |                       | AWS region when using AWS OpenSearch with IAM (e.g. `us-east-1`). When set, requests are signed with SigV4 using the default credential chain (env, instance role, etc.). The OpenSearch client is then used without reading the server, and `engine_client` can only be `auto` or `opensearch`. Omit for self‑hosted Elasticsearch/OpenSearch.                                               |

!!! note "Using a proxy for AWS OpenSearch STS credentials"

    When using AWS credentials (e.g. IAM roles), the backend calls AWS STS to obtain credentials; that STS traffic does not use the system proxy by default. Set `aws:proxy_enabled` to `true` and set `http_proxy` and/or `https_proxy` in the **Network and security** section above to route STS calls through a proxy. The proxy does not apply to traffic to the OpenSearch cluster itself.

#### Redis

| Parameter                  | Environment variable        | Default value | Description                                                                           |
|:---------------------------|:----------------------------|:--------------|:--------------------------------------------------------------------------------------|
| redis:mode                 | REDIS__MODE                 | single        | Connect to redis in "single", "sentinel or "cluster"  mode                            |
| redis:namespace            | REDIS__NAMESPACE            |               | Namespace (to use as prefix)                                                          |
| redis:hostname             | REDIS__HOSTNAME             | localhost     | Hostname of the Redis Server                                                          |
| redis:hostnames            | REDIS__HOSTNAMES            |               | Hostnames definition for Redis cluster or sentinel mode: a list of host:port objects. |
| redis:tls_servername       | REDIS__TLS_SERVERNAME       |               | Optional shared server name used for TLS SNI and certificate validation. In cluster mode, leave empty to validate each node individually. |
| redis:tls_cluster_node_mode| REDIS__TLS_CLUSTER_NODE_MODE| `false`       | When set to `true`, each cluster node certificate is validated individually. |
| redis:port                 | REDIS__PORT                 | 6379          | Port of the Redis Server                                                              |
| redis:sentinel_master_name | REDIS__SENTINEL_MASTER_NAME |               | Name of your Redis Sentinel Master (mandatory in sentinel mode)                       |
| redis:sentinel_username    | REDIS__SENTINEL_USERNAME    |               | Username to authenticate on Redis Sentinel. `changeme` and `default` are default credentials with a default password (see `app:credentials:secure_by_default`), checked in `sentinel` mode only, and not when targeted by a supported remote credentials provider |
| redis:sentinel_password    | REDIS__SENTINEL_PASSWORD    |               | Password to authenticate on Redis Sentinel. `changeme` is a default credential (see `app:credentials:secure_by_default`), checked in `sentinel` mode only, and not when targeted by a supported remote credentials provider |
| redis:use_ssl              | REDIS__USE_SSL              | `false`       | Is the Redis Server has TLS enabled                                                   |
| redis:username             | REDIS__USERNAME             |               | Username of the Redis Server. `changeme` and `default` are default credentials with a default password (see `app:credentials:secure_by_default`), not checked when targeted by a supported remote credentials provider |
| redis:password             | REDIS__PASSWORD             |               | Password of the Redis Server. `changeme` is a default credential (see `app:credentials:secure_by_default`), not checked when targeted by a supported remote credentials provider |
| redis:database             | REDIS__DATABASE             |               | Database of the Redis Server (only work in single mode)                               |
| redis:ca                   | REDIS__CA                   | []            | List of path(s) of the CA certificate(s)                                              |
| redis:trimming             | REDIS__TRIMMING             | 2000000       | Number of elements to maintain in the stream. (0 = unlimited)                         |
| redis:max_event_length     | REDIS__MAX_EVENT_LENGTH     | 0             | Maximum size (in bytes) of a stream event before its content is offloaded to file storage. (0 = disabled) |

#### RabbitMQ

| Parameter                                   | Environment variable              | Default value | Description                                 |
|:--------------------------------------------|:----------------------------------|:--------------|:--------------------------------------------|
| rabbitmq:hostname                           | RABBITMQ__HOSTNAME                | localhost     | Hostname of the RabbitMQ server             |
| rabbitmq:port                               | RABBITMQ__PORT                    | 5672          | Port of the RabbitMQ server                 |
| rabbitmq:hostname_management                | RABBITMQ__HOSTNAME_MANAGEMENT     |               | Hostname of the RabbitMQ Management Plugin  |
| rabbitmq:port_management                    | RABBITMQ__PORT_MANAGEMENT         | 15672         | Port of the RabbitMQ Management Plugin      |
| rabbitmq:username                           | RABBITMQ__USERNAME                | guest         | RabbitMQ user. Should be changed: `guest` and `changeme` are default credentials with a default password (see `app:credentials:secure_by_default`) |
| rabbitmq:password                           | RABBITMQ__PASSWORD                | guest         | RabbitMQ password. Must be changed: `guest` and `changeme` are default credentials (see `app:credentials:secure_by_default`) |
| rabbitmq:vhost                              | RABBITMQ__VHOST                   | "/"           | RabbitMQ virtual host                       |
| rabbitmq:queue_type                         | RABBITMQ__QUEUE_TYPE              | "classic"     | RabbitMQ Queue Type ("classic" or "quorum") |
| -                                           | -                                 | -             | -                                           |
| rabbitmq:use_ssl                            | RABBITMQ__USE_SSL                 | `false`       | Use TLS connection                          |
| rabbitmq:use_ssl_cert                       | RABBITMQ__USE_SSL_CERT            |               | Path or cert content                        |
| rabbitmq:use_ssl_key                        | RABBITMQ__USE_SSL_KEY             |               | Path or key content                         |
| rabbitmq:use_ssl_pfx                        | RABBITMQ__USE_SSL_PFX             |               | Path or pfx content                         |
| rabbitmq:use_ssl_ca                         | RABBITMQ__USE_SSL_CA              | []            | List of path(s) of the CA certificate(s)    |
| rabbitmq:use_ssl_passphrase                 | RABBITMQ__USE_SSL_PASSPHRASE      |               | Passphrase for the key certificate          |
| rabbitmq:use_ssl_reject_unauthorized        | RABBITMQ__USE_SSL_REJECT_UNAUTHORIZED | Inherits `tls:reject_unauthorized` | Reject rabbit self signed certificate       |
| -                                           | -                                 | -             | -                                           |
| rabbitmq:management_ssl                     | RABBITMQ__MANAGEMENT_SSL          | `false`       | Is the Management Plugin has TLS enabled    |
| rabbitmq:management_ssl_reject_unauthorized | RABBITMQ__MANAGEMENT_SSL_REJECT_UNAUTHORIZED | Inherits `tls:reject_unauthorized` | Reject management self signed certificate   |

#### S3 Bucket

| Parameter           | Environment variable | Default value  | Description                                                                                                                                                                                                                 |
|:--------------------|:---------------------|:---------------|:----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| minio:endpoint      | MINIO__ENDPOINT      | localhost      | Hostname of the S3 Service. Example if you use AWS Bucket S3: __s3.us-east-1.amazonaws.com__ (if `minio:bucket_region` value is _us-east-1_). This parameter value can be omitted if you use Silo as an S3 Bucket Service.  |
| minio:port          | MINIO__PORT          | 9000           | Port of the S3 Service. For AWS Bucket S3 over HTTPS, this value can be changed (usually __443__).                                                                                                                          |
| minio:use_ssl       | MINIO__USE_SSL       | `false`        | Indicates whether the S3 Service has TLS enabled. For AWS Bucket S3 over HTTPS, this value could be `true`.                                                                                                                 |
| minio:access_key    | MINIO__ACCESS_KEY    | ChangeMe       | Access key for the S3 Service. Should be changed, unless `minio:use_aws_role` or a remote credentials provider is used: `changeme` and `minioadmin` are default credentials with a default secret key (see `app:credentials:secure_by_default`). |
| minio:secret_key    | MINIO__SECRET_KEY    | ChangeMe       | Secret key for the S3 Service. Must be changed, unless `minio:use_aws_role` or a remote credentials provider is used: `changeme` and `minioadmin` are default credentials (see `app:credentials:secure_by_default`). |
| minio:bucket_name   | MINIO__BUCKET_NAME   | opencti-bucket | S3 bucket name. Useful to change if you use AWS.                                                                                                                                                                            |
| minio:bucket_region | MINIO__BUCKET_REGION | us-east-1      | Region of the S3 bucket if you are using AWS. This parameter value can be omitted if you use Silo as an S3 Bucket Service.                                                                                                  |
| minio:use_aws_role  | MINIO__USE_AWS_ROLE  | `false`        | Indicates whether to use AWS role auto credentials. When this parameter is configured, the `minio:access_key` and `minio:secret_key` parameters are not necessary.                                                          |

!!! note "Using a proxy for AWS S3"

    To route both STS (credential) calls and S3 traffic from the backend through an HTTP or HTTPS proxy, set `http_proxy` and/or `https_proxy` in the **Network and security** section above, then set `aws:proxy_enabled` to `true`.

#### SMTP Service

| Parameter                  | Environment variable        | Default value | Description                                                                                                          |
|:---------------------------|:----------------------------|:--------------|:----------------------------------------------------------------------------------------------------------------------------------|
| smtp:enabled               | SMTP__ENABLED               | `true`        | Enable or disable SMTP email sending                                                                                 |
| smtp:hostname              | SMTP__HOSTNAME              |               | SMTP Server hostname                                                                                                 |
| smtp:port                  | SMTP__PORT                  | 465           | SMTP Port (25 or 465 for TLS)                                                                                        |
| smtp:use_ssl               | SMTP__USE_SSL               | `false`       | SMTP over TLS                                                                                                        |
| smtp:reject_unauthorized   | SMTP__REJECT_UNAUTHORIZED   | Inherits `tls:reject_unauthorized` | Enable TLS certificate check                                                                                         |
| smtp:require_tls           | SMTP__REQUIRE_TLS           | Inherits `tls:reject_unauthorized` | When `smtp:use_ssl` is `false` and credentials are set, require the server to upgrade the connection with STARTTLS: otherwise the email is not sent |
| smtp:auth_type             | SMTP__AUTH_TYPE             | `basic`       | Authentication type: `basic` or `oauth2`                                                                             |
| smtp:username              | SMTP__USERNAME              |               | SMTP username (Basic Auth only)                                                                                      |
| smtp:password              | SMTP__PASSWORD              |               | SMTP password (Basic Auth only)                                                                                      |
| smtp:oauth_user            | SMTP__OAUTH_USER            |               | OAuth2: email address of the SMTP mailbox                                                                            |
| smtp:oauth_client_id       | SMTP__OAUTH_CLIENT_ID       |               | OAuth2: client ID registered with the identity provider                                                              |
| smtp:oauth_client_secret   | SMTP__OAUTH_CLIENT_SECRET   |               | OAuth2: client secret associated with the client ID                                                                  |
| smtp:oauth_issuer          | SMTP__OAUTH_ISSUER          |               | OAuth2: OIDC issuer URL of the identity provider (used for discovery and refresh token grant)                        |
| smtp:oauth_refresh_token   | SMTP__OAUTH_REFRESH_TOKEN   |               | OAuth2: long-lived refresh token used to obtain a fresh access token before each email is sent                       |
| smtp:forced_sender_email   | SMTP__FORCED_SENDER_EMAIL   |               | When set, forces all emails to use this address as sender and disables the UI-based SMTP configuration               |
| smtp:connection_timeout    | SMTP__CONNECTION_TIMEOUT    | 10000         | Maximum time, in milliseconds, to wait for the TCP connection to the SMTP server                                     |
| smtp:greeting_timeout      | SMTP__GREETING_TIMEOUT      | 10000         | Maximum time, in milliseconds, to wait for the SMTP server greeting after the connection opens                       |

!!! warning "STARTTLS and credentials"

    Without `smtp:use_ssl`, the connection starts unencrypted and is upgraded with STARTTLS only if the server offers it. An attacker on the network can remove this offer and read the password or OAuth2 token. With `smtp:require_tls`, the platform does not send the email when the connection is not upgraded, and the SMTP check at startup reports the server as down. This check runs before the settings are loaded, so it only covers the configuration file: with the interface-based configuration, the failure shows when an email is sent, or when the publisher manager starts.

    Against such an attacker, `smtp:require_tls` only protects the credentials when the server certificate is verified (`smtp:reject_unauthorized`, or `tls:reject_unauthorized` when it is not set): otherwise the attacker can complete STARTTLS with their own certificate.

    A warning is logged at startup when credentials are set and STARTTLS is not required, or when the server certificate is not verified. The same rules apply to the [interface-based configuration](../administration/smtp-configuration.md), with its **Require STARTTLS** and **Reject unauthorized certificates** options.

!!! note "Interface-based SMTP configuration"

    OpenCTI also supports configuring SMTP entirely from the **Settings > Security > SMTP configuration** interface, without requiring a deployment restart. When the **Use configuration in interface** toggle is enabled in the interface, the platform uses the settings stored in the database and ignores the backend JSON/env configuration.

    The backend parameters above act as a fallback when the interface configuration is not enabled. Exception: `smtp:connection_timeout` and `smtp:greeting_timeout` always come from the backend configuration and also apply when the interface configuration is enabled.

    See [SMTP configuration](../administration/smtp-configuration.md) for details.

!!! note "OAuth2 authentication (provider-agnostic)"

    Many SMTP providers no longer accept Basic Authentication (for example Microsoft 365 deprecated it in 2025). OpenCTI supports OAuth2 with the **Refresh Token Grant** for any OIDC-compliant identity provider: Microsoft Entra ID, Google Workspace, Okta, Keycloak, and others.

    Set `smtp:auth_type` to `oauth2` and provide the five `oauth_*` fields. The platform refreshes the access token before every email is sent, so OpenCTI instances stay able to send mail indefinitely once the refresh token is valid.

!!! note "OAuth2 authentication (provider-specific configuration)"

     Some providers require additional configuration for the OAuth2 client. For example, Microsoft 365 requires the client to be registered as a "public client" and to use the "OAuth 2.0 authorization grant flow for devices" (device code flow) to obtain the refresh token. Refer to your provider's documentation for any specific requirements.

    !!! warning "Required SMTP scope"

        The OAuth2 refresh token must have been granted the scope that allows sending email through SMTP. For Microsoft 365 this is `https://outlook.office.com/SMTP.Send` together with `offline_access`. For Google Workspace this is `https://mail.google.com/`. Refer to your provider's documentation for the exact scope.

    Basic Auth (`smtp:auth_type: basic`) remains the default and is unaffected by this configuration.

#### AI Service

!!! note "AI deployment and cloud services"

    There are several possibilities for [Enterprise Edition](../administration/enterprise.md) customers to use OpenCTI AI endpoints:

     - Use the Filigran AI Service leveraging our custom AI model using the token given by the support team.
     - Use OpenAI, MistralAI or AzureAI cloud endpoints using your own tokens.
     - Deploy or use local AI endpoints.

| Parameter              | Environment variable        | Default value | Description                                                                   |
|:-----------------------|:----------------------------|:--------------|:------------------------------------------------------------------------------|
| ai:enabled             | AI__ENABLED                 | true          | Enable AI capabilities                                                        |
| ai:type                | AI__TYPE                    | mistralai     | AI type (`openai`, `mistralai` or `azureopenai`)                              |
| ai:endpoint            | AI__ENDPOINT                |               | Endpoint URL (empty means default cloud service)                              |
| ai:token               | AI__TOKEN                   |               | Token for endpoint credentials                                                |
| ai:model               | AI__MODEL                   |               | Model to be used for text generation (depending on type)                      |
| ai:model_images        | AI__MODEL_IMAGES            |               | Model to be used for image generation (depending on type)                     |
| ai:version             | AI__VERSION                 |               | The version of the deployment server (used for AzureAI)                       |
| ai:ai_azure_instance   | AI__AI_AZURE_INSTANCE       |               | The Azure instance name you use (https://<ai_azure_instance>.openai.azure.ai) |
| ai:ai_azure_deployment | AI__AI_AZURE_DEPLOYMENT     |               | The Azure deployment (often equal to the model used)                          |

#### Protect Sensitive Configurations

| Parameter                                                               | Environment variable                                      | Default value                                                                                                            | Description                                          |
|:------------------------------------------------------------------------|:----------------------------------------------------------|:-------------------------------------------------------------------------------------------------------------------------|:-----------------------------------------------------|
| protected_sensitive_config:enabled                                      | PROTECT_SENSITIVE_CONFIG__ENABLED                         | true                                                                                                                     | Enable Protect Sensitive Configurations              |
| protected_sensitive_config:markings:enabled                             | PROTECT_SENSITIVE_CONFIG__MARKINGS__ENABLED               | true                                                                                                                     | Protect Markings                                     |
| protected_sensitive_config:markings:protected_definitions               | PROTECT_SENSITIVE_CONFIG__MARKINGS__PROTECTED_DEFINITIONS | ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED", "PAP:CLEAR", "PAP:GREEN", "PAP:AMBER", "PAP:RED"] | List of protected Markings definitions               |
| protected_sensitive_config:groups:enabled                               | PROTECT_SENSITIVE_CONFIG__GROUPS__ENABLED                 | true                                                                                                                     | Enabled Groups protection                            |
| protected_sensitive_config:groups:protected_names                       | PROTECT_SENSITIVE_CONFIG__GROUPS__PROTECTED_NAMES         | ["Administrators", "Connectors", "Default"]                                                                              | List of protected Groups                             |
| protected_sensitive_config:roles:enabled                                | PROTECT_SENSITIVE_CONFIG__ROLES__ENABLED                  | true                                                                                                                     | Enabled Roles protection                             |
| protected_sensitive_config:roles:protected_names                        | PROTECT_SENSITIVE_CONFIG__ROLES__PROTECTED_NAMES          | ["Administrator", "Connector", "Default"]                                                                                | List of protected Roles                              |
| protected_sensitive_config:rules:enabled                                | PROTECT_SENSITIVE_CONFIG__RULES__ENABLED                  | true                                                                                                                     | Enabled Rules protection                             |
| protected_sensitive_config:ce_ee_toggle:enabled                         | PROTECT_SENSITIVE_CONFIG__CE_EE_TOGGLE__ENABLED           | true                                                                                                                     | Enabled Enterpise/Community Editon toggle protection |
| protected_sensitive_config:file_indexing:enabled                        | PROTECT_SENSITIVE_CONFIG__FILE_INDEXING__ENABLED          | true                                                                                                                     | Enabled File Indexing protection                     |
| protected_sensitive_config:platform_organization:enabled                | PROTECT_SENSITIVE_CONFIG__PLATFORM_ORGANIZATION__ENABLED  | true                                                                                                                     | Enabled main Platform Organization protection        |

#### Using a credentials provider

In some cases, it may not be possible to put directly dependencies credentials directly in environment variables or static configuration. The platform can then retrieve them from a credentials provider. Here is the list of supported providers:

| Credentials provider | Provider key |
|:---------------------|:-------------|
| CyberArk             | `cyberark`   | 

For each dependency, special configuration keys are available to ensure the platform retrieves credentials during start process. Not all dependencies support this mechanism, here is the exhaustive list:

| Dependency     | Prefix          |
|:---------------|:----------------|
| ElasticSearch  | `elasticsearch` | 
| S3 Storage     | `minio`         |
| Redis          | `redis`         |
| OpenID secrets | `oic`           |

##### Common configurations

| Parameter                                                       | Environment variable                                              | Default value | Description                         |
|:----------------------------------------------------------------|:------------------------------------------------------------------|:--------------|:------------------------------------|
| `{prefix}`:credentials_provider:https_cert:reject_unauthorized  | `{PREFIX}`__CREDENTIALS_PROVIDER__HTTPS_CERT__REJECT_UNAUTHORIZED | Inherits `tls:reject_unauthorized` | Reject unauthorized TLS connection  |
| `{prefix}`:credentials_provider:https_cert:crt                  | `{PREFIX}`__CREDENTIALS_PROVIDER__HTTPS_CERT__CRT                 |               | Path to the HTTPS certificate       |
| `{prefix}`:credentials_provider:https_cert:key                  | `{PREFIX}`__CREDENTIALS_PROVIDER__HTTPS_CERT__KEY                 |               | Path to the HTTPS key               |
| `{prefix}`:credentials_provider:https_cert:ca                   | `{PREFIX}`__CREDENTIALS_PROVIDER__HTTPS_CERT__CA                  |               | Path to the HTTPS CA certificate    |

##### CyberArk

| Parameter                                                 | Environment variable                                         | Default value | Description                                                                          |
|:----------------------------------------------------------|:-------------------------------------------------------------|:--------------|:-------------------------------------------------------------------------------------|
| `{prefix}`:credentials_provider:cyberark:uri              | `{PREFIX}`__CREDENTIALS_PROVIDER__CYBERARK__URI              |               | The URL of the CyberArk endpoint for credentials retrieval (GET request)             |
| `{prefix}`:credentials_provider:cyberark:app_id           | `{PREFIX}`__CREDENTIALS_PROVIDER__CYBERARK__APP_ID           |               | The used application ID for the dependency within CyberArk                           |
| `{prefix}`:credentials_provider:cyberark:safe             | `{PREFIX}`__CREDENTIALS_PROVIDER__CYBERARK__SAFE             |               | The used safe key for the dependency within CyberArk                                 |
| `{prefix}`:credentials_provider:cyberark:object           | `{PREFIX}`__CREDENTIALS_PROVIDER__CYBERARK__OBJECT           |               | The used object key for the dependency within CyberArk                               |
| `{prefix}`:credentials_provider:cyberark:default_splitter | `{PREFIX}`__CREDENTIALS_PROVIDER__CYBERARK__DEFAULT_SPLITTER | :             | Default splitter of the credentials results, for "username:password", default is ":" |
| `{prefix}`:credentials_provider:cyberark:field_targets    | `{PREFIX}`__CREDENTIALS_PROVIDER__CYBERARK__FIELD_TARGETS    | []            | Fields targets in the data content response after splitting                          |

Here is an example for ElasticSearch:

Environment variables:
```yaml
- ELASTICSEARCH__CREDENTIALS_PROVIDER__CYBERARK__URI=http://my.cyberark.com/AIMWebService/api/Accounts
- ELASTICSEARCH__CREDENTIALS_PROVIDER__CYBERARK__APP_ID=opencti-elastic
- ELASTICSEARCH__CREDENTIALS_PROVIDER__CYBERARK__SAFE=mysafe-key
- ELASTICSEARCH__CREDENTIALS_PROVIDER__CYBERARK__OBJECT=myobject-key
- "ELASTICSEARCH__CREDENTIALS_PROVIDER__CYBERARK__DEFAULT_SPLITTER=:" # As default is already ":", may not be necessary
- "ELASTICSEARCH__CREDENTIALS_PROVIDER__CYBERARK__FIELD_TARGETS=[\"username\",\"password\"]"
```

JSON version:
```json
{
  "elasticsearch": {
    "credentials_provider": {
      "cyberark": {
        "uri": "http://my.cyberark.com/AIMWebService/api/Accounts",
        "app_id": "opencti-elastic",
        "safe": "mysafe-key",
        "object": "myobject-key",
        "default_splitter": ":",
        "field_targets": [
          "username",
          "password"
        ]
      }
    }
  }
}
```

Another example for the S3 storage (`minio` section) using certificate:

Environment variables:
```yaml
- MINIO__CREDENTIALS_PROVIDER__HTTPS_CERT__CRT=/cert_volume/mycert.crt
- MINIO__CREDENTIALS_PROVIDER__HTTPS_CERT__KEY=/cert_volume/mycert.key
- MINIO__CREDENTIALS_PROVIDER__HTTPS_CERT__CA=/cert_volume/ca.crt
- MINIO__CREDENTIALS_PROVIDER__CYBERARK__URI=http://my.cyberark.com/AIMWebService/api/Accounts
- MINIO__CREDENTIALS_PROVIDER__CYBERARK__APP_ID=opencti-s3
- MINIO__CREDENTIALS_PROVIDER__CYBERARK__SAFE=mysafe-key
- MINIO__CREDENTIALS_PROVIDER__CYBERARK__OBJECT=myobject-key
- "MINIO__CREDENTIALS_PROVIDER__CYBERARK__DEFAULT_SPLITTER=:" # As default is already ":", may not be necessary
- "MINIO__CREDENTIALS_PROVIDER__CYBERARK__FIELD_TARGETS=[\"access_key\",\"secret_key\"]"
```

<a id="engines-schedules-managers"></a>
### Engines, Schedules and Managers

| Parameter                                            | Environment variable                                  | Default value                    | Description                                                                                                                                    |
|:-----------------------------------------------------|:------------------------------------------------------|:---------------------------------|:-----------------------------------------------------------------------------------------------------------------------------------------------|
| rule_engine:enabled                                  | RULE_ENGINE__ENABLED                                  | `true`                           | Enable/disable the rule engine                                                                                                                 |
| rule_engine:lock_key                                 | RULE_ENGINE__LOCK_KEY                                 | rule_engine_lock                 | Lock key of the engine in Redis                                                                                                                |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| history_manager:enabled                              | HISTORY_MANAGER__ENABLED                              | `true`                           | Enable/disable the history manager                                                                                                             |
| history_manager:lock_key                             | HISTORY_MANAGER__LOCK_KEY                             | history_manager_lock             | Lock key for the manager in Redis                                                                                                              |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| task_scheduler:enabled                               | TASK_SCHEDULER__ENABLED                               | `true`                           | Enable/disable the task scheduler                                                                                                              |
| task_scheduler:lock_key                              | TASK_SCHEDULER__LOCK_KEY                              | task_manager_lock                | Lock key for the scheduler in Redis                                                                                                            |
| task_scheduler:interval                              | TASK_SCHEDULER__INTERVAL                              | 10000                            | Interval to check new task to do (in ms)                                                                                                       |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| sync_manager:enabled                                 | SYNC_MANAGER__ENABLED                                 | `true`                           | Enable/disable the sync manager                                                                                                                |
| sync_manager:lock_key                                | SYNC_MANAGER__LOCK_KEY                                | sync_manager_lock                | Lock key for the manager in Redis                                                                                                              |
| sync_manager:interval                                | SYNC_MANAGER__INTERVAL                                | 10000                            | Interval to check new sync feeds to consume (in ms)                                                                                            |
| sync_manager:file_reference_mode_enabled             | SYNC_MANAGER__FILE_REFERENCE_MODE_ENABLED             | `false`                          | Stage large synced files in S3 and send only a reference to the worker, see [Live streams](../usage/import/internal-streams.md#large-files)    |
| sync_manager:file_reference_mode_size_threshold_kb   | SYNC_MANAGER__FILE_REFERENCE_MODE_SIZE_THRESHOLD_KB   | 5000                             | Files above this size (in KB) are staged, smaller files stay inline                                                                            |
| sync_manager:file_reference_mode_max_size_mb         | SYNC_MANAGER__FILE_REFERENCE_MODE_MAX_SIZE_MB         | 5120                             | Staged files above this size (in MB) are skipped                                                                                               |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| sync_inflight_cleanup_manager:enabled                | SYNC_INFLIGHT_CLEANUP_MANAGER__ENABLED                | follows `sync_manager:file_reference_mode_enabled` | Enable/disable the cleanup of staged sync files that were never consumed                                                                       |
| sync_inflight_cleanup_manager:lock_key               | SYNC_INFLIGHT_CLEANUP_MANAGER__LOCK_KEY               | sync_inflight_cleanup_manager_lock | Lock key for the manager in Redis                                                                                                              |
| sync_inflight_cleanup_manager:interval               | SYNC_INFLIGHT_CLEANUP_MANAGER__INTERVAL               | 3600000                          | Interval to check staged sync files (in ms)                                                                                                    |
| sync_inflight_cleanup_manager:ttl                    | SYNC_INFLIGHT_CLEANUP_MANAGER__TTL                    | 604800000                        | Age after which a staged sync file that was never consumed is deleted (in ms)                                                                  |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| expiration_scheduler:enabled                         | EXPIRATION_SCHEDULER__ENABLED                         | `true`                           | Enable/disable the scheduler                                                                                                                   |
| expiration_scheduler:lock_key                        | EXPIRATION_SCHEDULER__LOCK_KEY                        | expired_manager_lock             | Lock key for the scheduler in Redis                                                                                                            |
| expiration_scheduler:interval                        | EXPIRATION_SCHEDULER__INTERVAL                        | 300000                           | Interval to check expired indicators (in ms)                                                                                                   |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| retention_manager:enabled                            | RETENTION_MANAGER__ENABLED                            | `true`                           | Enable/disable the retention manager                                                                                                           |
| retention_manager:lock_key                           | RETENTION_MANAGER__LOCK_KEY                           | retention_manager_lock           | Lock key for the manager in Redis                                                                                                              |
| retention_manager:interval                           | RETENTION_MANAGER__INTERVAL                           | 60000                            | Interval to check items to be deleted (in ms)                                                                                                  |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| notification_manager:enabled                         | NOTIFICATION_MANAGER__ENABLED                         | `true`                           | Enable/disable the notification manager                                                                                                        |
| notification_manager:lock_live_key                   | NOTIFICATION_MANAGER__LOCK_LIVE_KEY                   | notification_live_manager_lock   | Lock live key for the manager in Redis                                                                                                         |
| notification_manager:lock_digest_key                 | NOTIFICATION_MANAGER__LOCK_DIGEST_KEY                 | notification_digest_manager_lock | Lock digest key for the manager in Redis                                                                                                       |
| notification_manager:interval                        | NOTIFICATION_MANAGER__INTERVAL                        | 10000                            | Interval to push notifications                                                                                                                 |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| ingestion_health_manager:enabled                     | INGESTION_HEALTH_MANAGER__ENABLED                     | `true`                           | Enable/disable the [ingestion health](../administration/ingestion-health.md) manager                                                           |
| ingestion_health_manager:lock_key                    | INGESTION_HEALTH_MANAGER__LOCK_KEY                    | ingestion_health_manager_lock    | Lock key for the manager in Redis                                                                                                              |
| ingestion_health_manager:interval                    | INGESTION_HEALTH_MANAGER__INTERVAL                    | 60000                            | Interval between two evaluations of the ingestions (in ms)                                                                                     |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| publisher_manager:enabled                            | PUBLISHER_MANAGER__ENABLED                            | `true`                           | Enable/disable the publisher manager                                                                                                           |
| publisher_manager:lock_key                           | PUBLISHER_MANAGER__LOCK_KEY                           | publisher_manager_lock           | Lock key for the manager in Redis                                                                                                              |
| publisher_manager:interval                           | PUBLISHER_MANAGER__INTERVAL                           | 10000                            | Interval to send notifications / digests (in ms)                                                                                               |
| publisher_manager:enable_buffering                   | PUBLISHER_MANAGER__ENABLE_BUFFERING                   | `true`                           | Enable/disable buffering of messages                                                                                                           |
| publisher_manager:buffering_seconds                  | PUBLISHER_MANAGER__BUFFERING_SECONDS                  | 60                               | Buffering windows used (in seconds)                                                                                                            |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| ingestion_manager:enabled                            | INGESTION_MANAGER__ENABLED                            | `true`                           | Enable/disable the ingestion manager                                                                                                           |
| ingestion_manager:lock_key                           | INGESTION_MANAGER__LOCK_KEY                           | ingestion_manager_lock           | Lock key for the manager in Redis                                                                                                              |
| ingestion_manager:interval                           | INGESTION_MANAGER__INTERVAL                           | 30000                            | Interval to check for new data in remote feeds                                                                                                 |
| ingestion_manager:rss_feed:min_interval_minutes      | INGESTION_MANAGER__RSS_FEED__MIN_INTERVAL_MINUTES     | 5                                | Minimum interval before requesting again same RSS Feed                                                                                         |
| ingestion_manager:rss_feed:user_agent                | INGESTION_MANAGER__RSS_FEED__USER_AGENT               |                                  | User agent to use for RSS Feed requests                                                                                                        |
| ingestion_manager:csv_feed:min_interval_minutes      | INGESTION_MANAGER__CSV_FEED__MIN_INTERVAL_MINUTES     | 5                                | Minimum interval before requesting again same CSV Feed                                                                                         |
| app:uri_deny_list                                    | APP__URI_DENY_LIST                                    | `[]`                             | JSON array of URI patterns to block for all ingestion feeds. See [Advanced feed configuration](../usage/import/advanced-feed-configuration.md) |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| playbook_manager:enabled                             | PLAYBOOK_MANAGER__ENABLED                             | `true`                           | Enable/disable the playbook manager                                                                                                            |
| playbook_manager:lock_key                            | PLAYBOOK_MANAGER__LOCK_KEY                            | publisher_manager_lock           | Lock key for the manager in Redis                                                                                                              |
| playbook_manager:interval                            | PLAYBOOK_MANAGER__INTERVAL                            | 60000                            | Interval to check new playbooks                                                                                                                |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| activity_manager:enabled                             | ACTIVITY_MANAGER__ENABLED                             | `true`                           | Enable/disable the activity manager                                                                                                            |
| activity_manager:lock_key                            | ACTIVITY_MANAGER__LOCK_KEY                            | activity_manager_lock            | Lock key for the manager in Redis                                                                                                              |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| connector_manager:enabled                            | CONNECTOR_MANAGER__ENABLED                            | `true`                           | Enable/disable the connector manager                                                                                                           |
| connector_manager:lock_key                           | CONNECTOR_MANAGER__LOCK_KEY                           | connector_manager_lock           | Lock key for the manager in Redis                                                                                                              |
| connector_manager:works_day_range                    | CONNECTOR_MANAGER__WORKS_DAY_RANGE                    | 7                                | Days range before considering the works as too old                                                                                             |
| connector_manager:interval                           | CONNECTOR_MANAGER__INTERVAL                           | 10000                            | Interval to check the state of the works                                                                                                       |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| import_csv_built_in_connector:enabled                | IMPORT_CSV_BUILT_IN_CONNECTOR__ENABLED                | `true`                           | Enable/disable the csv import connector                                                                                                        |
| import_csv_built_in_connector:validate_before_import | IMPORT_CSV_BUILT_IN_CONNECTOR__VALIDATE_BEFORE_IMPORT | `false`                          | Validates the bundle before importing                                                                                                          |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| file_index_manager:enabled                           | FILE_INDEX_MANAGER__ENABLED                           | `true`                           | Enable/disable the file indexing manager                                                                                                       |
| file_index_manager:stream_lock_key                   | FILE_INDEX_MANAGER__STREAM_LOCK                       | file_index_manager_stream_lock   | Stream lock key for the manager in Redis                                                                                                       |
| file_index_manager:interval                          | FILE_INDEX_MANAGER__INTERVAL                          | 60000                            | Interval to check for new files                                                                                                                |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| indicator_decay_manager:enabled                      | INDICATOR_DECAY_MANAGER__ENABLED                      | `true`                           | Enable/disable the indicator decay manager                                                                                                     |
| indicator_decay_manager:lock_key                     | INDICATOR_DECAY_MANAGER__LOCK_KEY                     | indicator_decay_manager_lock     | Lock key for the manager in Redis                                                                                                              |
| indicator_decay_manager:interval                     | INDICATOR_DECAY_MANAGER__INTERVAL                     | 60000                            | Interval to check for indicators to update                                                                                                     |
| indicator_decay_manager:batch_size                   | INDICATOR_DECAY_MANAGER__BATCH_SIZE                   | 10000                            | Number of indicators handled by the manager                                                                                                    |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| platform_usage_metrics_manager:enabled               | PLATFORM_USAGE_METRICS_MANAGER__ENABLED               | `false`                          | Enable/disable the manager that collects storage and ingestion usage metrics. Disabled by default; while disabled, these metrics are reported as `null` by `/health` and not exported to Prometheus. Interval and TTL are shared with `app:health_monitoring:usage_metrics_interval`. |
| platform_usage_metrics_manager:lock_key              | PLATFORM_USAGE_METRICS_MANAGER__LOCK_KEY              | platform_usage_metrics_manager_lock | Lock key for the manager in Redis                                                                                                           |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| garbage_collection_manager:enabled                   | GARBAGE_COLLECTION_MANAGER__ENABLED                   | `true`                           | Enable/disable the trash manager                                                                                                               |
| garbage_collection_manager:lock_key                  | GARBAGE_COLLECTION_MANAGER__LOCK_KEY                  | garbage_collection_manager_lock  | Lock key for the manager in Redis                                                                                                              |
| garbage_collection_manager:interval                  | GARBAGE_COLLECTION_MANAGER__INTERVAL                  | 60000                            | Interval to check for trash elements to delete                                                                                                 |
| garbage_collection_manager:batch_size                | GARBAGE_COLLECTION_MANAGER__BATCH_SIZE                | 10000                            | Number of trash elements to delete at once                                                                                                     |
| garbage_collection_manager:deleted_retention_days    | GARBAGE_COLLECTION_MANAGER__DELETED_RETENTION_DAYS    | 7                                | Days after which elements in trash are deleted                                                                                                 |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| session_presence_manager:enabled                     | SESSION_PRESENCE_MANAGER__ENABLED                     | `true`                           | Enable/disable the manager that logs out the sessions whose last tab is closed, see [Logout when the last tab is closed](../administration/session-presence.md) |
| session_presence_manager:lock_key                    | SESSION_PRESENCE_MANAGER__LOCK_KEY                    | session_presence_manager_lock    | Lock key of the manager in Redis                                                                                                               |
| session_presence_manager:interval                    | SESSION_PRESENCE_MANAGER__INTERVAL                    | 5000                             | Interval in ms between two checks of the abandoned sessions                                                                                    |
| -                                                    | -                                                     | -                                | -                                                                                                                                              |
| telemetry_manager:lock_key                           | TELEMETRY_MANAGER__LOCK_KEY                           | telemetry_manager_lock           | Lock key for the manager in Redis                                                                                                              |
| telemetry_manager:exporter_prometheus                | TELEMETRY_MANAGER__EXPORTER_PROMETHEUS                |                                  | Port exposing the Filigran telemetry metrics to Prometheus (for example `14271`); unset keeps the endpoint off                                 |
| telemetry_manager:exporter_prometheus_host           | TELEMETRY_MANAGER__EXPORTER_PROMETHEUS_HOST           | `0.0.0.0`                        | IPv4 address the Filigran telemetry Prometheus endpoint listens on                                                                             |


!!! note "Manager's duties"
    
    A description of each manager's duties is available on [a dedicated page](advanced/managers.md).

## Worker and connector

Can be configured manually using the configuration file `config.yml` or through environment variables.

The platform option `tls:reject_unauthorized` does not apply to workers and connectors. Their TLS certificate verification defaults to `opencti:tls_reject_unauthorized`, inherited by `opencti:ssl_verify` and `mq:use_ssl_reject_unauthorized` below, and by `worker:listen_api_ssl_verify` for connectors in HTTP mode. It is disabled by default for now and will be enabled by default in an upcoming version: set `OPENCTI_TLS_REJECT_UNAUTHORIZED=true` to opt in.

| Parameter                      | Environment variable           | Default value | Description                                                |
|:-------------------------------|:-------------------------------|:--------------|:-----------------------------------------------------------|
| opencti:url                    | OPENCTI_URL                    |               | The URL of the OpenCTI platform                            |
| opencti:token                  | OPENCTI_TOKEN                  |               | A token of an administrator account with bypass capability |
| opencti:tls_reject_unauthorized | OPENCTI_TLS_REJECT_UNAUTHORIZED | `false`      | Default TLS certificate verification of workers and connectors |
| opencti:ssl_verify             | OPENCTI_SSL_VERIFY             | Inherits `opencti:tls_reject_unauthorized` | Verify the TLS certificate of the OpenCTI platform |
| -                              | -                              | -             | -                                                          |
| mq:use_ssl                     | /                              | /             | Depending of the API configuration (fetch from API)        |
| mq:use_ssl_ca                  | MQ_USE_SSL_CA                  |               | Path or ca content                                         |
| mq:use_ssl_cert                | MQ_USE_SSL_CERT                |               | Path or cert content                                       |
| mq:use_ssl_key                 | MQ_USE_SSL_KEY                 |               | Path or key content                                        |
| mq:use_ssl_passphrase          | MQ_USE_SSL_PASSPHRASE          |               | Passphrase for the key certificate                         |
| mq:use_ssl_reject_unauthorized | MQ_USE_SSL_REJECT_UNAUTHORIZED | Inherits `opencti:tls_reject_unauthorized` | Reject rabbit self signed certificate |

### Worker specific configuration

#### Logging

| Parameter                      | Environment variable           | Default value | Description                                                |
|:-------------------------------|:-------------------------------|:--------------|:-----------------------------------------------------------|
| worker:log_level               | WORKER_LOG_LEVEL               | info          | The log level (error, warning, info or debug)              |

#### Technical

| Parameter               | Environment variable    | Default value | Description                                                                                                                                                              |
|:------------------------|:------------------------|:--------------|:-------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| worker:objects_max_refs | WORKER_OBJECTS_MAX_REFS | 0             | The refs amount threshold: if set to a value higher than 0, all objects that have a number of refs higher than this will be sent to a dead letter queue and not ingested |

#### Missing-reference retry schedule

When the platform rejects an object because a referenced entity is not ingested yet (`MISSING_REFERENCE_ERROR`), the worker waits and retries up to 4 times. By default it waits a flat random 1 to 3 seconds before each retry. The exponential schedule waits less on the first retry and more on the last ones (0.5 s, 1 s, 2 s, 4 s on average, with jitter), which fits the common case where the referenced entity lands a fraction of a second later. These settings are environment variables only (read by the `pycti` library, so they also apply to connectors importing bundles directly).

| Parameter | Environment variable                      | Default value | Description                                                                                                      |
|:----------|:------------------------------------------|:--------------|:-----------------------------------------------------------------------------------------------------------------|
| -         | OPENCTI_MISSING_REF_RETRY_EXPONENTIAL     | false         | Enable the exponential retry schedule for missing references (`true` / `false`)                                  |
| -         | OPENCTI_MISSING_REF_RETRY_INITIAL_DELAY   | 0.5           | Exponential schedule only: average wait in seconds before the first retry (minimum 0)                            |
| -         | OPENCTI_MISSING_REF_RETRY_FACTOR          | 2             | Exponential schedule only: multiplier applied to the wait at each retry (minimum 1, 1 = constant wait)           |

#### Telemetry

| Parameter                          | Environment variable               | Default value | Description                               |
|:-----------------------------------|:-----------------------------------|:--------------|:------------------------------------------|
| worker:telemetry_enabled           | WORKER_TELEMETRY_ENABLED           | false         | Enable the Prometheus endpoint            |
| worker:telemetry_prometheus_port   | WORKER_PROMETHEUS_TELEMETRY_PORT   | 14270         | Port of the Prometheus endpoint           |
| worker:telemetry_prometheus_host   | WORKER_PROMETHEUS_TELEMETRY_HOST   | 0.0.0.0       | Listen address of the Prometheus endpoint |

### Connector specific configuration

For specific connector configuration, you need to check each connector behavior.

## ElasticSearch

If you want to adapt the memory consumption of ElasticSearch, you can use these options:

```bash
# Add the following environment variable:
"ES_JAVA_OPTS=-Xms8g -Xmx8g"
```

This can be done in configuration file in the `jvm.conf` file.

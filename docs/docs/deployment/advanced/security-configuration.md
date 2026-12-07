# Focus on security configuration for your deployment

For an easy first user experience or to avoid breaking changes, OpenCTI is configured with a default security configuration that is not strict.
However, for production deployment, it is recommended to review and adapt the security configuration of your platform.

The full list of configuration can be found in the [configuration page](../configuration.md).

## Rate limiting

OpenCTI includes a built-in rate limiting mechanism to protect the platform from abuse and ensure fair usage.
If there is no component in your infrastructure to handle rate limiting, consider using the built-in mechanism of OpenCTI to protect your platform.

More information about rate limiting configuration can be found in the [dedicated documentation page](rate-limiting.md).

## Client IP address behind a reverse proxy

Behind a reverse proxy, a load balancer or an ingress, the platform receives every connection from the proxy. The proxy gives the address of the client in the `X-Forwarded-For` header, and the protocol and host the client used in `X-Forwarded-Proto` and `X-Forwarded-Host`. The rate limit, the IP allow list and the audit logs use the client IP address. When `app:base_url` is not set, the platform URL is built from the protocol and host.

Any client can send these headers, so the platform only accepts them from trusted proxies:

- loopback, always;
- the entries of `trust_proxy_addresses`: IP addresses, CIDR ranges or the `loopback`, `linklocal` and `uniquelocal` names;
- every link-local and private address, while `app:http:trust_only_listed_proxies` is `false` (the default for now).

Trusting every private address lets any machine of the internal network choose its client IP address, and sometimes external clients too, when the deployment translates their address (Docker userland proxy, Kubernetes `externalTrafficPolicy: Cluster`). It will be disabled by default in an upcoming version. Until then, the platform logs a warning naming each unlisted address whose `X-Forwarded-*` headers are used, at most once per address per hour. If the address is one of your reverse proxies, add it to `trust_proxy_addresses`. Otherwise, do not list it: its headers will simply be ignored once only the listed proxies are trusted.

Never list an address that every client comes through, such as the gateway of a Docker bridge network or the node addresses of a Kubernetes cluster with `externalTrafficPolicy: Cluster`: every client could then choose its IP address again, and the warning would stop. A reverse proxy is a service you run (nginx, Traefik, an ingress controller), with its own address.

To opt in now, list your reverse proxies in `trust_proxy_addresses`, then set `app:http:trust_only_listed_proxies` to `true`. Without the proxy in the list, the platform ignores the headers of the proxy:

- it sees the proxy address as the address of every client: all clients share one rate limit budget, and the IP allow list and the audit logs only see the proxy;
- without `app:base_url`, the platform URL uses the protocol of the connection between the proxy and the platform and its `Host` header (for example `http://` instead of `https://`).

An invalid entry in `trust_proxy_addresses` prevents the platform from starting.

### Docker Compose

Give the reverse proxy a fixed address in a network it shares with the platform. In this fragment, the `opencti` service only joins the `opencti` network: add this network to the other services the platform connects to (Redis, Elasticsearch, MinIO, RabbitMQ), or keep the `default` network in its list.

```yaml
services:
  nginx:
    networks:
      opencti:
        ipv4_address: 172.28.0.10
  opencti:
    environment:
      - TRUST_PROXY_ADDRESSES=172.28.0.10
      - APP__HTTP__TRUST_ONLY_LISTED_PROXIES=true
    networks:
      - opencti
networks:
  opencti:
    ipam:
      config:
        - subnet: 172.28.0.0/16
```

### Kubernetes

The ingress controller pods connect to the platform from the pod network. List a range reserved for the ingress controller pods, for example a dedicated IP pool of your network plugin:

```yaml
env:
  - name: TRUST_PROXY_ADDRESSES
    value: "10.244.100.0/24"
  - name: APP__HTTP__TRUST_ONLY_LISTED_PROXIES
    value: "true"
```

Listing the whole pod CIDR range of the cluster works, but lets every pod of the cluster choose its client IP address.

For the ingress controller to receive the real client IP address, its service needs `externalTrafficPolicy: Local` (or the PROXY protocol with an external load balancer).

## Public dashboards authorized domains

To prevent your public dashboards from being embedded in unauthorized websites, you can configure the list of authorized domains (`app:public_dashboard_authorized_domains`).

## Unsecure HTTP resources

For a fully secure platform, you should disable the loading of unsecure (HTTP) resources by setting `app:allow_unsecure_http_resources` to `false`, or `app:http:secure_by_default` to `true`.

Setting `app:allow_unsecure_http_resources` to `false` explicitly also makes the browser upgrade every HTTP request of the platform to HTTPS (`upgrade-insecure-requests`): the platform must then be served over HTTPS, or its interface no longer loads. `app:http:secure_by_default` alone does not upgrade the requests.

## Public live streams read by other websites

A public live stream is served without authentication. By default for now, the platform also lets any website read it from the browser of its visitors (`Access-Control-Allow-Origin: *`). On a platform only reachable from an internal network, a website visited by an employee can then read the public live streams through the browser of that employee.

To opt in now, set `app:http:allow_cross_origin_public_streams` to `false`, or `app:http:secure_by_default` to `true`. A browser page hosted on another website can then no longer read the public live streams, and its console shows a CORS error. Set the option to `true` to keep such a page working.

Authenticated live streams are never readable from another website. Connectors, synchronizers, scripts and the platform interface are not affected: the browser rule only applies to pages hosted on another website.

## Inline scripts

The Content-Security-Policy of the platform blocks inline scripts (no `'unsafe-inline'` in `script-src`).

The HTML of `app:script_snippet` is inline in the platform page. When this snippet is set, the Content-Security-Policy allows inline scripts again. For a strict Content-Security-Policy, leave `app:script_snippet` empty.

## Session timeout

To ensure that user sessions are not kept alive indefinitely, you should configure a session timeout (`app:session_timeout`) that matches your security policy.

More information can be found in the [dedicated documentation](../../administration/cookies.md).

## Logs redaction

To avoid leaking sensitive information in your logs, you can configure the list of GraphQL input fields that should be redacted (`app:app_logs:logs_redacted_inputs`).

More information can be found in the [configuration page](../configuration.md#errors).

## Error messages and request id

The error responses of the HTTP endpoints (files, authentication, health check, TAXII, CSV feeds, live streams, chatbot) do not expose internal details. A platform failure answers a generic message, and the full error is written in the platform logs. The messages written for the caller (authentication, access, validation, not found) are kept.

Every response carries an `X-Request-ID` header, also given in the error bodies (`request_id`, or `error_id` for TAXII) and written in the error log line. To investigate an error, search the logs for this id. When the request already has a `X-Request-ID` header, for example set by a reverse proxy, the platform reuses it if it is at most 128 characters of letters, digits, `.`, `_` and `-`.

The GraphQL errors carry the `request_id` in their `extensions`, on the HTTP and WebSocket endpoints, and keep their details by default. With `app:graphql:show_error_details` set to `false`, a platform failure answers only its code, a generic message and this `request_id`, and its full error is written in the platform logs with this id. The errors written for the caller keep their message and data.

The health check (`/health`) only names the failing dependencies and their errors with the access key and `details=true`.

## Audit request headers

To enhance your audit logs, you can specify a list of HTTP headers to be included in the trace (`app:audit_logs:trace_request_headers`).

More information can be found in the [configuration page](../configuration.md#audit).

## Ingestion URL filtering

To protect your platform against SSRF (Server-Side Request Forgery), you can define a list of URIs that should be blocked for all ingestion feeds (`app:uri_deny_list`).

More information can be found in the [advanced feed configuration page](../../usage/import/advanced-feed-configuration.md).

## Artifact encryption password

When handling potentially malicious files (artifacts), OpenCTI uses an encrypted ZIP format. You can change the password used for these archives (`app:artifact_zip_password`).

More information can be found in the [configuration page](../configuration.md#functional-customization).

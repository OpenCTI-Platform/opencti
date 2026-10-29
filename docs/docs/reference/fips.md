# FIPS 140-3 deployment

## Introduction

For organizations that need to deploy OpenCTI in a FIPS 140-3 compliant environment, we provide FIPS 140-3 compliant OpenCTI images for all components of the platform. Please note that you will also need to deploy the dependencies (ElasticSearch / OpenSearch, Redis, etc.) with FIPS 140-3 compliant cryptography to have a fully compliant OpenCTI technological stack.

!!! note "OpenCTI FIPS 140-3 compliant builds"

    The OpenCTI platform, workers and connectors FIPS 140-3 compliant images are based on [Alpine Linux with the OpenSSL FIPS provider enabled](https://github.com/FiligranHQ/docker-python-nodejs-fips), maintained by the Filigran engineering team.

## Compliance posture

All cryptography in the OpenCTI FIPS 140-3 images goes through the **OpenSSL FIPS provider 3.1.2**, the module validated under **CMVP certificate #4985**, valid until 10 March 2030. FIPS mode is active by default: no flag, environment variable or configuration step is required to deploy in it.

The module is built from the validated source distribution, unmodified, by the procedure documented in its Security Policy for integrators embedding the module in their own product, with integrity verification and the required self-tests enabled. Non-approved algorithms are refused rather than substituted.

The images therefore support these claims:

* They perform cryptography through the OpenSSL FIPS provider 3.1.2, validated under CMVP certificate #4985.
* The module is built from the validated source distribution, unmodified, by the procedure documented in its Security Policy, with integrity verification and self-tests enabled.
* FIPS mode is enforced: non-approved algorithms are refused, not substituted.

The full posture is described in [`FIPS.md`](https://github.com/FiligranHQ/docker-python-nodejs-fips/blob/main/FIPS.md), in the base image repository.

## Dependencies

### AWS Native Services in FedRAMP compliant environment

It is important to remind that OpenCTI is fully compatible with AWS native services and all dependencies are available in both [FedRAMP Moderate (East / West)](https://aws.amazon.com/compliance/services-in-scope/FedRAMP/) and [FedRAMP High (GovCloud)](https://aws.amazon.com/compliance/services-in-scope/FedRAMP/) scopes.

* Amazon OpenSearch Service (OpenSearch)
* Amazon ElastiCache (Redis)
* Amazon MQ (RabbitMQ)
* Amazon Simple Storage Service (S3 bucket)

### ElasticSearch / OpenSearch

ElasticSearch supports FIPS 140-3 from version 9.4, and from 8.19.15 in the 8.x line, using the Bouncy Castle FIPS 2.x libraries as the Java security provider. Earlier versions support FIPS 140-2 with the Bouncy Castle 1.x libraries. There is a [comprehensive guide](https://www.elastic.co/docs/deploy-manage/security/fips-es) in the Elastic documentation.

Alternatively, please note that Elastic is also providing an [ElasticSearch FedRAMP authorized cloud offering](https://www.elastic.co/industries/public-sector/fedramp).  

### Redis

Redis does not provide FIPS 140 compliant Docker images but supports very well custom [tls-ciphersuites](https://github.com/redis/redis/issues/7802) that can be configured to use the system OpenSSL library in FIPS mode. 

Alternatively, you can use a [Stunnel](https://www.stunnel.org/) TLS endpoint to ensure encrypted communication between OpenCTI and Redis. There are a few examples available, [here](https://github.com/kientv/redis-stunnel) or [here](https://github.com/Runnable/redis-stunnel).

### RabbitMQ

RabbitMQ does not provide FIPS 140 compliant Docker images but, as Redis, supports [custom cipher suites](https://www.rabbitmq.com/docs/ssl#cipher-suites). Also, it is confirmed since RabbitMQ version 3.12.5, the associated Erlang build (> 26.1), [supports FIPS mode on OpenSSL 3](https://www.rabbitmq.com/docs/which-erlang).

Alternatively, you can use a [Stunnel](https://www.stunnel.org/) TLS endpoint to ensure encrypted communication between OpenCTI and RabbitMQ.

### S3 Bucket / MinIO

MinIO used to provide FIPS 140 compliant Docker images, but the project has been archived and Docker Hub no longer serves the `minio/minio` repository. The FIPS images remain downloadable from Quay.io ([quay.io/minio/minio](https://quay.io/repository/minio/minio?tab=tags), tags suffixed with `.fips`, the last one being `RELEASE.2025-01-18T00-31-37Z.fips`), but they are no longer maintained upstream, and Silo ([pgsty/silo](https://github.com/pgsty/silo)), the community-maintained fork of MinIO, does not publish FIPS-validated builds either.

In a FIPS 140 compliant environment, prefer an S3 endpoint that is already validated, for example the [AWS S3 FIPS endpoints](https://aws.amazon.com/compliance/fips/) or the object storage service of your platform. If you deploy the frozen MinIO FIPS images instead, check them against your compliance requirements first. RustFS, the object storage of the reference Docker deployment since OpenCTI 7.26XXXX.0, states that it is [not FIPS 140-3 (or 140-2) validated](https://github.com/rustfs/rustfs/blob/1.0.4/docs/operations/kms-cryptographic-compliance.md) as of RustFS 1.0.4.

## OpenCTI stack

### Platform

For the platform, we provide [FIPS 140-3 compliant Docker images](https://hub.docker.com/r/opencti/platform/tags?page=1&name=fips). Use the tag `{version}-fips` instead of `{version}`, for example `opencti/platform:7.261116.0-fips` or, for an LTS release, `opencti/platform:7.260811.0-lts.2-fips`, and follow the [standard Docker deployment](../deployment/installation.md) procedure. The `latest-fips` tag points to the latest release, LTS releases excluded.

### Worker

For the worker, we provide [FIPS 140-3 compliant Docker images](https://hub.docker.com/r/opencti/worker/tags?page=1&name=fips). Use the same tag format as the platform, `{version}-fips`, for example `opencti/worker:7.261116.0-fips`, and follow the [standard Docker deployment](../deployment/installation.md) procedure.

!!! note "Architecture"

    The FIPS 140-3 compliant images of the platform and the worker are built for `linux/amd64` only. There is no `arm64` variant.

### Connectors

All connectors have FIPS 140-3 compliant Docker images. For each connector you need to deploy, please use the tag `{version}-fips` instead of `{version}` and  follow the [standard deployment](../deployment/connectors.md) procedure. An example is available on [Docker Hub](https://hub.docker.com/r/opencti/connector-export-file-stix/tags?page=1&name=fips). 

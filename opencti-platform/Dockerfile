# syntax=docker/dockerfile:1.29
FROM node:22-alpine3.23 AS base


##############################
### Build builder
##############################

FROM base AS builder

# For layer optimisation, start by installing resources not dependant from source code
RUN <<EOT
  set -euxo pipefail

  apk --no-cache add make g++ python3 python3-dev
  rm -f /usr/lib/python*/EXTERNALLY-MANAGED
  python3 -m ensurepip
  npm install -g corepack
EOT

WORKDIR /opt/opencti

COPY .yarnrc.yml package.json yarn.lock ./
COPY patch/ ./patch/
COPY opencti-platform/eslint-plugin-custom-rules/package.json ./opencti-platform/eslint-plugin-custom-rules/
COPY opencti-platform/opencti-front/package.json ./opencti-platform/opencti-front/
COPY opencti-platform/opencti-graphql/package.json ./opencti-platform/opencti-graphql/

ENV YARN_ENABLE_IMMUTABLE_INSTALLS="true"
# Print native build output (re2) in the build log instead of a lost /tmp/xfs-*/build.log
ENV YARN_ENABLE_INLINE_BUILDS="true"
# node-gyp fallback of native modules uses the headers shipped in the node image, no download from nodejs.org
ENV npm_config_nodedir="/usr/local"


##############################
### Build back
##############################

FROM builder AS builder-back

# TAG_VERSION used to generate connector manifest on a tag during yarn build. Default to rolling manifest
ARG TAG_VERSION
ENV TAG_VERSION="${TAG_VERSION}"

RUN yarn workspaces focus opencti-graphql

WORKDIR /opt/opencti/opencti-platform/opencti-graphql

# Copy all remaining sources
COPY opencti-platform/opencti-graphql/ ./
RUN yarn build:prod

##############################
### Build front
##############################

FROM builder AS builder-front

RUN yarn workspaces focus opencti-front

WORKDIR /opt/opencti/opencti-platform/opencti-front

# Copy all remaining sources and build
COPY opencti-platform/opencti-front/ ./
RUN yarn build

##############################
### Build production image
##############################

FROM base AS app

RUN <<EOT
  set -euxo pipefail

  apk --no-cache upgrade
  apk --no-cache add tini python3 python3-dev
  rm /var/log/apk.log
  rm -f /usr/lib/python*/EXTERNALLY-MANAGED
  python3 -m ensurepip
EOT

RUN --mount=type=bind,source=opencti-platform/opencti-graphql/src/python/requirements.txt,target=/opt/opencti/src/python/requirements.txt <<EOT
  set -euxo pipefail

  apk --no-cache add -t .pip_deps git
  pip3 install --no-cache-dir --requirement /opt/opencti/src/python/requirements.txt
  apk del .pip_deps
  rm /var/log/apk.log
EOT

RUN <<EOT
  set -euxo pipefail

  rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /opt/yarn-v1.22.22
  rm -f /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg
EOT

WORKDIR /opt/opencti

COPY --from=builder-back /opt/opencti/opencti-platform/opencti-graphql/build/ ./build/
COPY --from=builder-back /opt/opencti/opencti-platform/opencti-graphql/config/ ./config/
COPY --from=builder-back /opt/opencti/opencti-platform/opencti-graphql/src/python/runtime/ ./src/python/runtime/
COPY --from=builder-back /opt/opencti/opencti-platform/opencti-graphql/static/ ./static/
COPY --from=builder-front /opt/opencti/opencti-platform/opencti-front/dist/ ./public/

ENV PYTHONUNBUFFERED="1"
ENV NODE_OPTIONS="--max_old_space_size=12288"
ENV NODE_ENV="production"

# Commit of a rolling build, reported to XTM One as <version>-dev.<sha7>; empty for a release image
ARG BUILD_COMMIT
ENV OPENCTI_BUILD_COMMIT="${BUILD_COMMIT}"

RUN <<EOT
  set -euxo pipefail

  install -m 0777 -d '/opt/opencti/logs'
  install -m 0777 -d '/opt/opencti/telemetry'
  install -m 0777 -d '/opt/opencti/.support'
EOT

VOLUME ["/opt/opencti/logs", "/opt/opencti/telemetry", "/opt/opencti/.support"]

ENTRYPOINT ["/sbin/tini", "--"]
CMD ["node", "build/back.mjs"]

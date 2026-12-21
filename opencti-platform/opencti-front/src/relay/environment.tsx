import { Environment, FetchPolicy, Observable, RecordSource, SelectorStoreUpdater, Store } from 'relay-runtime';
import type { GraphQLSubscriptionConfig } from 'relay-runtime';
import type { RequestParameters, Variables } from 'relay-runtime';
import type { GraphQLTaggedNode, OperationType } from 'relay-runtime';
import { Subject, timer } from 'rxjs';
import { debounce } from 'rxjs/operators';
import React, { ReactNode } from 'react';
import { commitLocalUpdate as CLU, commitMutation as CM, fetchQuery as FQ, QueryRenderer as QR, requestSubscription as RS } from 'react-relay';
import { urlMiddleware, RelayNetworkLayer } from 'react-relay-network-modern';
import type { SubscribeFunction } from 'react-relay-network-modern';
import * as R from 'ramda';
import { createClient } from 'graphql-ws';
import type { EventClosedListener, EventPingListener, EventPongListener } from 'graphql-ws';
import uploadMiddleware from './uploadMiddleware';
import { trackSubscription } from './subscriptionTracker';
import type { RelayError } from './relayTypes';

/** A button shown in a message, e.g. "Undo" after an action. */
export interface MessageAction {
  label: string;
  onClick: () => void;
}

interface ServiceMessage {
  type: string;
  text?: unknown;
  fullError?: unknown;
  action?: MessageAction;
}

// Service bus
const MESSENGER$ = new Subject<ServiceMessage[]>().pipe(
  debounce(() => timer(500)),
) as Subject<ServiceMessage[]>;
export const MESSAGING$ = {
  messages: MESSENGER$,
  notifyError: (text: unknown) => MESSENGER$.next([{ type: 'error', text }]),
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- untyped error API, see the note on commitMutation
  notifyRelayError: (error: any) => {
    const errors: RelayError['res']['errors'] = error.res.errors ?? [];
    const messages = errors.map((e) => ({
      type: 'error',
      text: e.message,
      fullError: e,
    }));
    MESSENGER$.next(messages);
  },
  notifyCustomRelayError: (error: RelayError, errorMessageMap: Record<string, string | ReactNode>) => {
    const messages = (error.res.errors ?? []).map((e) => ({
      type: 'error',
      text: errorMessageMap[e.name ?? ''] ?? e.message,
      fullError: e,
    }));
    MESSENGER$.next(messages);
  },
  notifySuccess: (text: unknown, options?: { action?: MessageAction }) => MESSENGER$.next([{ type: 'message', text, action: options?.action }]),
  notifyWarning: (text: unknown) => MESSENGER$.next([{ type: 'warning', text }]),
  notifyNLQ: (text: unknown) => MESSENGER$.next([{ type: 'nlq', text }]),
  toggleNav: new Subject(),
  redirect: new Subject(),
};

// Default application exception.
export class ApplicationError extends Error {
  data: unknown;

  constructor(errors: unknown) {
    super();
    this.data = errors;
  }
}

// Network
// The backend fills the base path in a meta element of index.html, as the CSP blocks inline scripts.
const basePath = document.querySelector<HTMLMetaElement>('meta[name="base-path"]')?.content ?? '';
const isEmptyPath = R.isEmpty(basePath);
const contextPath = isEmptyPath || basePath === '/' ? '' : basePath;
export const APP_BASE_PATH = isEmptyPath || contextPath.startsWith('/') ? contextPath : `/${contextPath}`;

// Create Network
let subscriptionClient: ReturnType<typeof createClient> | undefined;
// The socket is also the presence of the tab: after a network loss or a sleep, the server may have closed it
// without the browser knowing (half-open socket), and the tab would stay without presence while in use.
// The client pings the server, and terminates the socket to reconnect when no pong comes back in time.
const KEEP_ALIVE_INTERVAL = 10000;
// Long enough not to drop a live socket while the tab is busy for a few seconds, short enough
// to reconnect within the grace period (next ping + pong timeout + first retry: about 24 s)
export const PONG_TIMEOUT = 10000;

/**
 * Listeners of the subscription client that terminate the socket when the pong of a ping sent
 * by the client does not come back within the timeout. The pings sent by the server, and the
 * pongs that answer them, are left alone: they say nothing about the server being reachable.
 */
export const createPongWatchdog = (terminate: () => void, timeout = PONG_TIMEOUT): {
  ping: EventPingListener;
  pong: EventPongListener;
  closed: EventClosedListener;
} => {
  let pongTimeout: ReturnType<typeof setTimeout> | undefined;
  return {
    ping: (received) => {
      if (!received) {
        clearTimeout(pongTimeout);
        // Terminate rather than close: a close handshake would wait for a server that is gone
        pongTimeout = setTimeout(terminate, timeout);
      }
    },
    pong: (received) => {
      if (received) {
        clearTimeout(pongTimeout);
      }
    },
    closed: () => clearTimeout(pongTimeout),
  };
};
export const createSubscriptionClient = (url: string, webSocketImpl?: unknown) => {
  const client = createClient({
    url,
    webSocketImpl,
    // Never give up reconnecting: the socket is also the presence of the tab for the platform
    // (logout when the last tab is closed), a tab without socket would silently stop being tracked.
    retryAttempts: Infinity,
    // A connection that cannot open (node down, network lost) fails with an error event, not a close event:
    // retried too, as the default only retries close events. Fatal close codes are still never retried:
    // the server closes with 4401 once the session of the socket has ended (logout, killed, expired), which fails
    // the subscriptions of that socket. The client stays usable: the next subscription, once logged in again,
    // opens a new socket. Logging in also reloads the page (LoginForm), which creates a new client anyway.
    shouldRetry: () => true,
    // Exponential backoff with jitter, capped to keep reconnecting promptly after a long outage
    retryWait: (retries) => new Promise((resolve) => {
      setTimeout(resolve, Math.min(1000 * 2 ** retries, 10000) + Math.floor(Math.random() * 2700 + 300));
    }),
    keepAlive: KEEP_ALIVE_INTERVAL,
    on: createPongWatchdog(() => client.terminate()),
  });
  return client;
};
const loc = window.location;
const isSecure = loc.protocol === 'https:' ? 's' : '';
const subscriptionUrl = `ws${isSecure}://${loc.host}${APP_BASE_PATH}/graphql`;
const subscribeFn = (request: RequestParameters, variables: Variables) => {
  if (!subscriptionClient) {
    // Lazy creation of the subscription client to connect only after auth
    subscriptionClient = createSubscriptionClient(subscriptionUrl);
  }
  const client = subscriptionClient;
  return Observable.create((sink) => {
    // Development builds only, Vite removes this branch from production builds.
    // Relay calls the returned cleanup on unsubscribe, complete and error alike.
    const release = import.meta.env.DEV ? trackSubscription(request.name) : undefined;
    const unsubscribe = client.subscribe({
      query: request.text as string,
      operationName: request.name,
      variables,
    }, sink);
    return () => {
      release?.();
      unsubscribe();
    };
  });
};
const fetchMiddleware = urlMiddleware({
  url: `${APP_BASE_PATH}/graphql`,
  credentials: 'same-origin',
  // Passes the GraphQL CSRF prevention (app:graphql:csrf_prevention:enabled), that rejects the uploads (multipart/form-data)
  // without it: a cross-site page cannot set a custom header without a CORS preflight. Kept by uploadMiddleware, that runs after.
  headers: (request) => ({ 'x-apollo-operation-name': request.operation.name }),
});
const network = new RelayNetworkLayer([fetchMiddleware, uploadMiddleware()], {
  subscribeFn: subscribeFn as unknown as SubscribeFunction,
});
const store = new Store(new RecordSource());
// Types whose id is the id of an object of another type, so they are stored under `Typename:id`.
// Connector: a sync's built-in twin connector shares the sync id (queue key).
// UserLogin: keyed by the id of its activity log event, the same id as the Log of that event in the audit view.
// The others are light projections reusing the id of the entity they describe (User, Group, Organization,
// MarkingDefinition, JsonMapper, CsvMapper, feed, deleted element...).
// WorkflowDefinitionMutationResult: the result of a workflow save or publish carries the id of its EntitySetting.
const namespacedTypenames = new Set([
  'MeUser', 'PublicSettings', 'Connector', 'UserLogin',
  'Creator', 'Assignee', 'Participant', 'Member', 'MeOrganization', 'MemberGroupRestriction', 'RequestAccessMember',
  'MarkingDefinitionShort', 'IngestionJsonMapperFromImport', 'IngestionDeduplicationUsage', 'ConnectorConfiguration',
  'NotifierConnector', 'RemoteStreamCollection', 'OpenCtiFile', 'WorkflowEntityRef', 'DraftResolvedId', 'DeletedElement',
  'RepresentativeWithId', 'AttributeRef', 'WorkflowDefinitionMutationResult',
]);
// Types whose id is not unique among objects of the same type, so they are never normalized by id (Relay then keys
// them under their parent). Dashboard variables and presets, mapper representations: ids kept through duplication and
// import. DefaultValue, Attribute: the id is a raw value. PlaybookComponentPort: 'out' in every component.
// XtmCounterpartResult: one per product with the same id. BackgroundTaskError: no unique id.
const unkeyedTypenames = new Set([
  'DashboardVariable', 'DashboardPreset', 'CsvMapperRepresentation', 'JsonMapperRepresentation', 'DefaultValue',
  'Attribute', 'PlaybookComponentPort', 'XtmCounterpartResult', 'BackgroundTaskError',
]);
export const getDataID = (fieldValue: { id?: string } | null | undefined, typeName: string) => {
  const id = fieldValue?.id;
  if (!id || unkeyedTypenames.has(typeName)) return null;
  if (namespacedTypenames.has(typeName)) {
    return `${typeName}:${id}`;
  }
  return id;
};
export const environment = new Environment({ network, store, getDataID });

// Dev only: Relay only logs store id collisions in the console, which is easy to miss. Show each one once.
if (import.meta.env.DEV) {
  const typeCollision = /conflicting types `(\w+)` and `(\w+)`/;
  // "references to the conflicting field, <field> and its id values" / "with conflicting field, <field> and its values"
  const fieldCollision = /conflicting field, (\S+) and its/;
  const reported = new Set<string>();
  const consoleError = console.error;
  // Merged in one toast, as the message bus keeps the last message of a burst and the toast shows one, and delayed,
  // as collisions found while the app boots come before the toast component listens.
  // ponytail: fixed delay, a replayed message bus if a collision on boot ever comes after it
  let pending: string[] = [];
  const flush = () => {
    MESSAGING$.notifyError(
      <>
        [dev] Relay store: {pending.join(' / ')}
        <br />
        Details in the console (filter &quot;conflicting&quot;), fix hints in relay/environment.tsx
      </>,
    );
    pending = [];
  };
  const notifyOnce = (key: string, text: string) => {
    if (!reported.has(key)) {
      reported.add(key);
      pending.push(text);
      if (pending.length === 1) setTimeout(flush, 3000);
    }
  };
  console.error = (...args: unknown[]) => {
    consoleError(...args);
    if (typeof args[0] !== 'string') return;
    const types = typeCollision.exec(args[0]);
    if (types) {
      // fix: classify the type in namespacedTypenames or unkeyedTypenames
      notifyOnce(`types:${types[1]}/${types[2]}`, `${types[1]} and ${types[2]} share an id`);
    }
    const field = fieldCollision.exec(args[0]);
    if (field) {
      // fix: the id is not unique, or the server resolves this field differently for the same object
      notifyOnce(`field:${field[1]}`, `objects with the same id disagree on "${field[1]}"`);
    }
  };
}

// Components
interface QueryRendererProps {
  variables?: Record<string, unknown>;
  query: GraphQLTaggedNode;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  render: (data: any) => ReactNode;
  fetchPolicy?: FetchPolicy;
}

type FetchQueryOptions = NonNullable<Parameters<typeof FQ>[3]>;

export const QueryRenderer = ({
  variables,
  query,
  render,
  fetchPolicy,
}: QueryRendererProps) => {
  return (
    <QR
      environment={environment}
      query={query}
      variables={variables ?? {}}
      fetchPolicy={fetchPolicy}
      render={(data) => {
        const { error } = data;
        if (error) {
          throw new ApplicationError(error);
        }
        return render(data);
      }}
    />
  );
};

export const buildErrorMessages = (error: RelayError) => (error.res.errors ?? []).map(
  (e) => ({
    type: 'error',
    text: e?.data?.reason ?? e.message,
  }));

export const defaultCommitMutation = {
  updater: undefined,
  optimisticUpdater: undefined,
  optimisticResponse: undefined,
  onCompleted: undefined,
  onError: undefined,
  setSubmitting: undefined,
};

export const relayErrorHandling = (
  error: Error,
  setSubmitting?: (submitted: boolean) => void,
  onError?: (e: Error, messages: { type: string; text: unknown }[]) => void,
) => {
  if (setSubmitting) setSubmitting?.(false);
  const relayError = error as unknown as RelayError;
  if (relayError && relayError.res && relayError.res.errors) {
    const authRequired = relayError.res.errors.filter(
      (e) => (e?.data?.type ?? e.message) === 'authentication',
    );
    if (authRequired.length > 0) {
      MESSAGING$.notifyError('Unauthorized action, please refresh your browser');
    } else if (onError) {
      const messages = buildErrorMessages(relayError);
      MESSAGING$.messages.next(messages);
      onError(error, messages);
    } else {
      const messages = buildErrorMessages(relayError);
      MESSAGING$.messages.next(messages);
    }
  }
};

// Relay functions
// The mutation API of this module is untyped, and so is the error shape its
// callers hand back. Both are spelled `any` rather than left implicit, so the
// remaining work is greppable while the rest of the workspace stays strict.
/* eslint-disable @typescript-eslint/no-explicit-any */
interface CommitMutationArgs {
  mutation: any;
  variables: any;
  updater?: any;
  optimisticUpdater?: any;
  optimisticResponse?: any;
  onCompleted?: any;
  onError?: any;
  setSubmitting?: any;
}
/* eslint-enable @typescript-eslint/no-explicit-any */

export const commitMutation = ({
  mutation,
  variables,
  updater,
  optimisticUpdater,
  optimisticResponse,
  onCompleted,
  onError,
  setSubmitting,
}: CommitMutationArgs) => CM(environment, {
  mutation,
  variables,
  updater,
  optimisticUpdater,
  optimisticResponse,
  onCompleted,
  onError: (error) => relayErrorHandling(error, setSubmitting, onError),
});

export const requestSubscription = <T extends OperationType>(args: GraphQLSubscriptionConfig<T>) => RS<T>(environment, args);

export const fetchQuery = <T extends OperationType>(
  query: GraphQLTaggedNode,
  args: T['variables'] = {},
  options?: FetchQueryOptions,
) => FQ<T>(environment, query, args, options);

export const commitLocalUpdate = (updater: SelectorStoreUpdater) => CLU(environment, updater);

export const handleErrorInForm = (
  e: Error,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- untyped error API, see the note on commitMutation
  setErrors: (e: any) => void,
) => {
  const error = e as unknown as RelayError;
  const formattedError = R.head(error.res.errors ?? []);
  if (formattedError?.data && formattedError.data.field) {
    setErrors({
      [formattedError.data.field]:
        formattedError.data.message || formattedError.data.reason,
    });
  } else {
    const messages = (error.res.errors ?? []).map(
      (e) => ({
        type: 'error',
        text: e?.data?.reason ?? e.message,
        fullError: e,
      }));
    MESSAGING$.messages.next(messages);
  }
};

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- untyped error API, see the note on commitMutation
export const handleError = (error: any) => {
  if (error && error.res && error.res.errors) {
    const errors: RelayError['res']['errors'] = error.res.errors ?? [];
    const messages = errors.map(
      (e) => ({
        type: 'error',
        text: e?.data?.message ?? e.message,
        fullError: e,
      }));
    MESSAGING$.messages.next(messages);
  }
};

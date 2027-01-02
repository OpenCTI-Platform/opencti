import React, { ReactNode, useCallback, useEffect, useRef, useState } from 'react';
import { GraphQLTaggedNode, OperationType, MutationParameters, commitMutation } from 'relay-runtime';
import ItemMarkings from '../../../components/ItemMarkings';
import { environment, fetchQuery, MESSAGING$ } from '../../../relay/environment';
import { useFormatter } from '../../../components/i18n';
import type { globalSearchQueriesSearchQuery$data } from './__generated__/globalSearchQueriesSearchQuery.graphql';
import type { globalSearchQueriesRelationsQuery$data } from './__generated__/globalSearchQueriesRelationsQuery.graphql';
import './globalSearch.css';

type Edges<C> = C extends { readonly edges?: ReadonlyArray<infer E> | null } ? NonNullable<E> : never;
/** Node type of a Relay connection. */
export type NodeOf<C> = NonNullable<Edges<NonNullable<C>> extends { readonly node?: infer N } ? N : never>;
export type SearchNode = NodeOf<globalSearchQueriesSearchQuery$data['globalSearch']>;
export type SearchRelation = NodeOf<globalSearchQueriesRelationsQuery$data['stixCoreRelationships']>;

export interface EntityRef {
  id: string;
  type: string;
  name: string;
}

export const plural = (count: number, noun: string) => `${count} ${noun}${count === 1 ? '' : 's'}`;

/** Flat list of the nodes of a connection. */
export const nodesOf = <N, >(connection: { readonly edges?: ReadonlyArray<{ readonly node?: N | null } | null | undefined> | null } | null | undefined): N[] => (
  (connection?.edges ?? []).flatMap((edge) => (edge?.node ? [edge.node] : []))
);

type LooseNode = { readonly id?: string; readonly entity_type?: string; readonly representative?: { readonly main: string } } | null | undefined;
export const toRef = (node: LooseNode): EntityRef | null => (
  node?.id && node.entity_type ? { id: node.id, type: node.entity_type, name: node.representative?.main ?? node.entity_type } : null
);

interface SearchQueryState<T extends OperationType> {
  data: T['response'] | null;
  loading: boolean;
  error: boolean;
  reload: () => void;
}

/** Small imperative query hook: keeps the previous data while the next one loads, so lists never flash. */
export const useSearchQuery = <T extends OperationType>(
  query: GraphQLTaggedNode,
  variables: T['variables'],
  { skip = false }: { skip?: boolean } = {},
): SearchQueryState<T> => {
  const [state, setState] = useState<{ data: T['response'] | null; loading: boolean; error: boolean }>({ data: null, loading: !skip, error: false });
  const [version, setVersion] = useState(0);
  const key = JSON.stringify(variables);
  useEffect(() => {
    if (skip) return undefined;
    setState((s) => ({ ...s, loading: true, error: false }));
    const subscription = fetchQuery<T>(query, JSON.parse(key)).subscribe({
      next: (data) => setState({ data, loading: false, error: false }),
      error: () => setState({ data: null, loading: false, error: true }),
    });
    return () => subscription.unsubscribe();
  }, [query, key, skip, version]);
  const reload = useCallback(() => setVersion((v) => v + 1), []);
  return { ...state, reload };
};

/** Runs a mutation as a promise; errors are shown by the platform message bar and rethrown. */
export const runMutation = <T extends MutationParameters>(mutation: GraphQLTaggedNode, variables: T['variables']) => (
  new Promise<T['response']>((resolve, reject) => {
    const fail = (error: { message?: string; res?: { errors?: { message: string }[] } }) => {
      MESSAGING$.notifyError(error.res?.errors?.[0]?.message ?? error.message ?? 'The action failed');
      reject(error);
    };
    commitMutation<T>(environment, {
      mutation,
      variables,
      onCompleted: (response, errors) => (errors?.length ? fail({ message: errors[0].message }) : resolve(response)),
      onError: fail,
    });
  })
);

export const useDebounced = <V, >(value: V, delay = 180): V => {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(timer);
  }, [value, delay]);
  return debounced;
};

const INVERSE: Record<string, string> = {
  uses: 'used by',
  targets: 'targeted by',
  indicates: 'indicated by',
  downloads: 'downloaded by',
  'attributed-to': 'behind',
  delivers: 'delivered by',
  drops: 'dropped by',
  mitigates: 'mitigated by',
  'originates-from': 'origin of',
  'located-at': 'location of',
  'part-of': 'includes',
  'related-to': 'related to',
  'based-on': 'basis of',
  exploits: 'exploited by',
  has: 'present in',
  controls: 'controlled by',
};
export const verb = (type: string, outgoing = true) => {
  const plain = type.replaceAll('-', ' ');
  return outgoing ? plain : (INVERSE[type] ?? `${plain} (incoming)`);
};

export const capitalize = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
export const ago = (date: string | number | null | undefined) => {
  if (!date) return '';
  const minutes = Math.round((Date.now() - new Date(date).getTime()) / 60000);
  if (minutes < 1) return 'Now';
  if (minutes < 60) return `${minutes} min`;
  if (minutes < 60 * 24) return `${Math.round(minutes / 60)} h`;
  if (minutes < 60 * 24 * 30) return `${Math.round(minutes / 1440)} d`;
  return new Date(date).toLocaleDateString();
};

export const Kbd = ({ children }: { children: ReactNode }) => <kbd className="gs-kbd">{children}</kbd>;

export const Seg = <V extends string>({ value, options, onChange, label }: {
  value: V;
  options: { value: V; label: ReactNode }[];
  onChange: (value: V) => void;
  label: string;
}) => (
  <div className="gs-seg" role="group" aria-label={label}>
    {options.map((option) => (
      <button
        type="button"
        key={option.value}
        className={option.value === value ? 'on' : ''}
        aria-pressed={option.value === value}
        onClick={() => onChange(option.value)}
      >
        {option.label}
      </button>
    ))}
  </div>
);

export const Inferred = () => <span className="gs-inferred-badge">Inferred</span>;

export const TypeLabel = ({ type }: { type: string }) => {
  const { t_i18n } = useFormatter();
  return <>{t_i18n(`entity_${type}`)}</>;
};

export const Markings = ({ markings }: { markings: React.ComponentProps<typeof ItemMarkings>['markingDefinitions'] }) => (
  markings?.length ? <ItemMarkings markingDefinitions={markings} limit={1} /> : <span className="gs-mute">No marking</span>
);

export const Empty = ({ children }: { children: ReactNode }) => <div className="gs-empty">{children}</div>;

export const usePageTitle = (title: string | undefined) => {
  useEffect(() => {
    if (!title) return undefined;
    // Some OpenCTI pages set no title of their own: do not leave ours behind.
    const previous = document.title;
    document.title = `${title} | OpenCTI`;
    return () => {
      document.title = previous;
    };
  }, [title]);
};

export const SearchPage = ({ title, actions, children }: { title: string; actions?: ReactNode; children: ReactNode }) => {
  usePageTitle(title);
  return (
    <div className="gs-page">
      <header className="gs-page-head">
        <h1>{title}</h1>
        {actions}
      </header>
      {children}
    </div>
  );
};

/** Latest value in a ref, for the global key handlers. */
export const useLatest = <V, >(value: V) => {
  const ref = useRef(value);
  ref.current = value;
  return ref;
};

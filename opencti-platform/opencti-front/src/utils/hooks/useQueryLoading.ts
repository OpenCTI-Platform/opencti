import { GraphQLTaggedNode, useQueryLoader, UseQueryLoaderLoadQueryOptions, VariablesOf } from 'react-relay';
import { OperationType, PreloadableConcreteRequest } from 'relay-runtime';
import { startTransition, useEffect, useRef } from 'react';
import { equals } from 'ramda';

// Reloads transition only when the loaded entity is unchanged: a list reload (filters, order, search)
// keeps its rows on screen, whereas another `id` (entity detail route) must suspend to the fallback.
const isSameEntity = (previous: object | undefined, next: object) => (
  (previous as { id?: unknown } | undefined)?.id === (next as { id?: unknown }).id
);

const useQueryLoading = <T extends OperationType>(
  query: GraphQLTaggedNode | PreloadableConcreteRequest<T>,
  variables: VariablesOf<T> = {},
  opts?: UseQueryLoaderLoadQueryOptions,
) => {
  const [queryRef, loadQuery] = useQueryLoader<T>(query);
  const varRef = useRef(variables);
  const loadedVarRef = useRef<object | undefined>(undefined);
  if (!equals(variables, varRef.current)) {
    varRef.current = variables;
  }
  // refetch when variables change; run as a transition so the current rows
  // stay on screen instead of suspending to the fallback
  useEffect(() => {
    // first load and entity changes stay urgent so the Suspense fallback shows; only same-entity reloads transition
    const transition = !!queryRef && isSameEntity(loadedVarRef.current, variables);
    loadedVarRef.current = variables;
    if (transition) {
      startTransition(() => {
        loadQuery(variables, { ...opts, fetchPolicy: 'store-and-network' });
      });
    } else {
      loadQuery(variables, { ...opts, fetchPolicy: 'store-and-network' });
    }
  }, [varRef.current]);

  return queryRef;
};

export const useQueryLoadingWithLoadQuery = <T extends OperationType>(
  query: GraphQLTaggedNode | PreloadableConcreteRequest<T>,
  variables: VariablesOf<T> = {},
  opts?: UseQueryLoaderLoadQueryOptions,
): ReturnType<typeof useQueryLoader<T>> => {
  const queryLoader = useQueryLoader<T>(query);
  const varRef = useRef(variables);
  const loadedVarRef = useRef<object | undefined>(undefined);
  if (!equals(variables, varRef.current)) {
    varRef.current = variables;
  }
  // refetch when variables change; run as a transition so the current rows
  // stay on screen instead of suspending to the fallback
  useEffect(() => {
    // first load and entity changes stay urgent so the Suspense fallback shows; only same-entity reloads transition
    const transition = !!queryLoader[0] && isSameEntity(loadedVarRef.current, variables);
    loadedVarRef.current = variables;
    if (transition) {
      startTransition(() => {
        queryLoader[1](variables, { ...opts, fetchPolicy: 'store-and-network' });
      });
    } else {
      queryLoader[1](variables, { ...opts, fetchPolicy: 'store-and-network' });
    }
  }, [varRef.current]);

  return queryLoader;
};

export default useQueryLoading;

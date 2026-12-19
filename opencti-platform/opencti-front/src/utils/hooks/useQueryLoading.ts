import { GraphQLTaggedNode, useQueryLoader, UseQueryLoaderLoadQueryOptions, VariablesOf } from 'react-relay';
import { OperationType, PreloadableConcreteRequest } from 'relay-runtime';
import { startTransition, useEffect, useRef } from 'react';
import { equals } from 'ramda';

const useQueryLoading = <T extends OperationType>(
  query: GraphQLTaggedNode | PreloadableConcreteRequest<T>,
  variables: VariablesOf<T> = {},
  opts?: UseQueryLoaderLoadQueryOptions,
) => {
  const [queryRef, loadQuery] = useQueryLoader<T>(query);
  const varRef = useRef(variables);
  if (!equals(variables, varRef.current)) {
    varRef.current = variables;
  }
  // refetch when variables change; run as a transition so the current rows
  // stay on screen instead of suspending to the fallback
  useEffect(() => {
    // first load stays urgent so the Suspense fallback shows; only reloads transition
    if (queryRef) {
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
  if (!equals(variables, varRef.current)) {
    varRef.current = variables;
  }
  // refetch when variables change; run as a transition so the current rows
  // stay on screen instead of suspending to the fallback
  useEffect(() => {
    // first load stays urgent so the Suspense fallback shows; only reloads transition
    if (queryLoader[0]) {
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

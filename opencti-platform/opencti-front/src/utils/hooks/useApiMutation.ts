import { Disposable, getRequest, GraphQLTaggedNode, IEnvironment, MutationConfig, MutationParameters, PayloadError } from 'relay-runtime';
import { useMutation, UseMutationConfig } from 'react-relay';
import { ReactNode, useCallback, useContext } from 'react';
import { MESSAGING$, relayErrorHandling } from '../../relay/environment';
import { RelayError } from '../../relay/relayTypes';
import { useDeferredCreation } from './useDeferredCreation';
import { CreationFeedbackContext } from './useCreationFeedback';

// A creation mutation has a `<type>Add` root field. The other mutations a creation dialog can send (e.g. Ask AI) are not deferred.
const isCreationMutation = (query: GraphQLTaggedNode) => {
  const [root] = getRequest(query).operation.selections;
  return root !== undefined && 'name' in root && root.name.endsWith('Add');
};

// The id of the object a creation mutation returns, e.g. `channelAdd { id }`
const createdObjectId = (query: GraphQLTaggedNode, response: unknown): string | undefined => {
  const [root] = getRequest(query).operation.selections;
  if (!root || !('name' in root)) return undefined;
  const created = (response as Record<string, { id?: string } | null> | null)?.[root.alias ?? root.name];
  return created?.id;
};

export interface UsiApiMutationOptions {
  errorMessage?: string | ReactNode;
  errorMessageMap?: Record<string, string | ReactNode>;
  successMessage?: string | ReactNode;
}

/**
 * Hook wrapping Relay useMutation to automatically display an error popup with a message if the mutation fails.
 *
 * When `DeferredCreationContext.isDeferredMode` is active (an entity created on the fly
 * inside a Form Intake), a creation mutation (`<type>Add`) is NOT dispatched to the server.
 * Instead, the raw `input` from `variables` is captured via the context so it can be
 * created with the form intake submission. The other mutations are sent as usual.
 */
const useApiMutation = <T extends MutationParameters>(
  query: GraphQLTaggedNode,
  fn?: (environment: IEnvironment, config: MutationConfig<T>) => Disposable,
  options?: UsiApiMutationOptions,
): [(args: UseMutationConfig<T>) => void, boolean] => {
  const { isDeferredMode, captureInput } = useDeferredCreation();
  const { confirmsCreation } = useContext(CreationFeedbackContext);
  const [commit, inFlight] = useMutation(query, fn);
  const commitWithError = useCallback((args: UseMutationConfig<T>) => {
    if (isDeferredMode && isCreationMutation(query)) {
      // Intercept the mutation: capture the raw input data and fake a successful
      // completion so the creation form closes gracefully without any server call.
      //
      // SDO mutations wrap the input: { input: { name, description, … } }
      // SCO mutations use flat top-level variables: { type: 'IPv4-Addr', IPv4Addr: { value: '…' }, … }
      const variables = args.variables as Record<string, unknown>;
      const inputData = (variables?.input as Record<string, unknown> | undefined) ?? variables;
      if (inputData) {
        captureInput(inputData);
      }
      // Suppress the success notification – the entity hasn't been created yet.
      args.onCompleted?.({} as T['response'], null);
      return;
    }
    commit({
      ...args,
      onError: (error: Error) => {
        if (args.onError) {
          args.onError(error);
          if (options?.errorMessageMap) {
            MESSAGING$.notifyCustomRelayError(error as unknown as RelayError, options.errorMessageMap);
          } else if (options?.errorMessage) {
            MESSAGING$.notifyError(options?.errorMessage);
          } else {
            MESSAGING$.notifyRelayError(error as unknown as RelayError);
          }
        } else relayErrorHandling(error);
      },
      onCompleted: (response: T['response'], errors: PayloadError[] | null) => {
        if (args.onCompleted) args.onCompleted(response, errors);
        const { successMessage } = options ?? {};
        if (!successMessage) return;
        const createdId = confirmsCreation && isCreationMutation(query) ? createdObjectId(query, response) : undefined;
        if (!createdId) {
          MESSAGING$.notifySuccess(successMessage);
          return;
        }
        // The creation forms give the created object to the view after their updater: the view is asked once it has it
        setTimeout(() => {
          if (!confirmsCreation?.(createdId)) MESSAGING$.notifySuccess(successMessage);
        }, 0);
      },
    });
  }, [commit, query, isDeferredMode, captureInput, confirmsCreation]);
  return [commitWithError, inFlight];
};

export default useApiMutation;

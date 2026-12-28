import { useContext, useEffect, useRef, useState } from 'react';
import { MutationParameters, SelectorStoreUpdater } from 'relay-runtime';
import { UseMutationConfig, VariablesOf } from 'react-relay';
import { CreationFeedbackContext } from './useCreationFeedback';
import type { BulkObjectType, BulkResultState } from '../../components/BulkResult';

interface UseBulkCommitArgs<M extends MutationParameters> {
  commit: (args: UseMutationConfig<M>) => void;
  relayUpdater?: SelectorStoreUpdater<M['response']>;
  type?: BulkObjectType;
}

interface UseBulkCommit_commits<M extends MutationParameters> {
  variables: VariablesOf<M>[];
  onStepError?: (err: Error, v: VariablesOf<M>) => void;
  onStepCompleted?: (v: VariablesOf<M>, response: M['response']) => void;
  onCompleted?: (total: number) => void;
  commit?: (args: UseMutationConfig<M>) => void;
}

function useBulkCommit<M extends MutationParameters>({
  commit: defaultCommit, // Default commit function
  relayUpdater,
  type = 'entities',
}: UseBulkCommitArgs<M>) {
  const { bulkCreation } = useContext(CreationFeedbackContext);

  const [count, setCount] = useState(0);
  const [currentCount, setCurrentCount] = useState(0);
  const [inError, setInError] = useState<[VariablesOf<M>, Error][]>([]);

  const onBulkCompleted = useRef<UseBulkCommit_commits<M>['onCompleted']>(undefined);

  const resetBulk = () => {
    setCount(0);
    setCurrentCount(0);
    setInError([]);
    bulkCreation?.onBulkEnd();
  };

  useEffect(() => {
    if (currentCount === count && count !== 0) {
      onBulkCompleted.current?.(count);
      if (count > 1) bulkCreation?.onBulkCompleted();
    }
  }, [count, currentCount]);

  // Accepts an optional `commit` function override
  const bulkCommit = ({
    commit = defaultCommit, // Fallback to default commit
    variables,
    onStepCompleted,
    onStepError,
    onCompleted,
  }: UseBulkCommit_commits<M> & { commit?: (args: UseMutationConfig<M>) => void }) => {
    if (!commit) {
      throw new Error('bulkCommit: No commit function provided.');
    }

    onBulkCompleted.current = onCompleted;
    // A single object is not a bulk creation: it has no result dialog
    const isBulk = variables.length > 1;
    if (isBulk) bulkCreation?.onBulkStart();
    setCount(variables.length);
    setCurrentCount(0);
    setInError([]);

    variables.forEach((variable) => {
      commit({
        variables: variable as VariablesOf<M>, // Explicitly cast variables
        updater: relayUpdater,
        onError: (error) => {
          setCurrentCount((c) => c + 1);
          setInError((err) => [...err, [variable as VariablesOf<M>, error]]);
          onStepError?.(error, variable);
        },
        onCompleted: (response) => {
          setCurrentCount((c) => c + 1);
          onStepCompleted?.(variable, response);
        },
      });
    });
  };

  // For <BulkResult {...bulkResultProps} />, rendered by the creation form
  const bulkResultProps: BulkResultState<VariablesOf<M>> = { count, currentCount, inError, type };

  return {
    bulkCommit,
    bulkCount: count,
    bulkCurrentCount: currentCount,
    bulkResultProps,
    resetBulk,
  };
}

export default useBulkCommit;

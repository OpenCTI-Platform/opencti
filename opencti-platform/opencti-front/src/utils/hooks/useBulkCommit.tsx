import React, { useContext, useEffect, useRef, useState } from 'react';
import { MutationParameters, SelectorStoreUpdater } from 'relay-runtime';
import { UseMutationConfig, VariablesOf } from 'react-relay';
import { Box, Typography } from '@mui/material';
import { Alert, ProgressBar, Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import Button from '@common/button/Button';
import { useTheme } from '@mui/material/styles';
import { useFormatter } from '../../components/i18n';
import type { Theme } from '../../components/Theme';
import { CreationFeedbackContext } from './useCreationFeedback';
import { getGraphQLResponseErrorsMessage } from '../../relay/graphQLResponseErrors';

type ObjectType = 'entities' | 'observables' | 'files';

interface UseBulkCommitArgs<M extends MutationParameters> {
  commit: (args: UseMutationConfig<M>) => void;
  relayUpdater?: SelectorStoreUpdater<M['response']>;
  type?: ObjectType;
}

interface UseBulkCommit_commits<M extends MutationParameters> {
  variables: VariablesOf<M>[];
  onStepError?: (err: Error, v: VariablesOf<M>) => void;
  onStepCompleted?: (v: VariablesOf<M>, response: M['response']) => void;
  onCompleted?: (total: number) => void;
  commit?: (args: UseMutationConfig<M>) => void;
}

interface BulkResultProps<M extends MutationParameters> {
  variablesToString: (variables: VariablesOf<M>) => string;
  // Other objects the creation made, e.g. "2 indicators created": shown once all are created
  extraResults?: string[];
}

function useBulkCommit<M extends MutationParameters>({
  commit: defaultCommit, // Default commit function
  relayUpdater,
  type = 'entities',
}: UseBulkCommitArgs<M>) {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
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

  const successLabel: Record<ObjectType, string> = {
    entities: t_i18n('entities created'),
    observables: t_i18n('observables created'),
    files: t_i18n('files imported'),
  };

  // Shown while the created objects are added to the surrounding container (files are never added to one)
  const addingLabel = (containerType: string) => (type === 'observables'
    ? t_i18n('Observables added to the {containerType}', { values: { containerType } })
    : t_i18n('Entities added to the {containerType}', { values: { containerType } }));

  // Shown while Undo removes them from the container
  const removingLabel = (containerType: string) => (type === 'observables'
    ? t_i18n('Observables removed from the {containerType}', { values: { containerType } })
    : t_i18n('Entities removed from the {containerType}', { values: { containerType } }));

  // The label is shown while it runs; once done, the bar stays full under it with its count
  const renderContainerProgress = (progress: { done: number; total: number; inProgress: boolean }, label: string) => (
    <Box sx={{ marginTop: theme.spacing(2) }}>
      {progress.inProgress && (
        <Typography sx={{ color: 'text.disabled' }}>{label}</Typography>
      )}
      <Box sx={{ display: 'flex', gap: theme.spacing(1.5), alignItems: 'center' }}>
        <ProgressBar
          style={{ flex: 1 }}
          aria-label={label}
          value={progress.total > 0 ? (progress.done / progress.total) * 100 : 0}
        />
        <Typography style={{ flexShrink: 0 }}>{`${progress.done}/${progress.total}`}</Typography>
      </Box>
    </Box>
  );

  const errorLabel: Record<ObjectType, string> = {
    entities: t_i18n('entities not created'),
    observables: t_i18n('observables not created'),
    files: t_i18n('files not imported'),
  };

  const alertProps = { elevation: 1, style: { marginTop: theme.spacing(2) } } as const;

  const BulkResult = ({ variablesToString, extraResults = [] }: BulkResultProps<M>) => (
    <>
      {currentCount === count && currentCount - inError.length > 0 && (
        <Alert {...alertProps} severity="success" title={`${currentCount - inError.length} ${successLabel[type]}`} />
      )}
      {count > 0 && currentCount === count && extraResults.map((result) => (
        <Alert key={result} {...alertProps} severity="success" title={result} />
      ))}
      {inError.length > 0 && (
        <Alert
          {...alertProps}
          severity="error"
          title={`${inError.length} ${errorLabel[type]}`}
          description={inError.map(([variables, error], index) => {
            const message = getGraphQLResponseErrorsMessage(error);
            return (
              <Box
                key={index}
                component="span"
                sx={{ display: 'flex', gap: theme.spacing(2), paddingBlock: theme.spacing(0.5), borderBottom: `1px solid ${theme.palette.divider}` }}
              >
                <Box component="span" sx={{ flexShrink: 0 }}>{variablesToString(variables)}</Box>
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Typography component="span" variant="inherit" noWrap tabIndex={0} sx={{ color: 'error.main', minWidth: 0, marginLeft: 'auto' }}>{message}</Typography>
                  </TooltipTrigger>
                  <TooltipContent>{message}</TooltipContent>
                </Tooltip>
              </Box>
            );
          })}
        />
      )}
      {/* After the creation's own result: the created objects are then added to the container */}
      {bulkCreation?.progress && (bulkCreation.progress.inProgress || bulkCreation.progress.total > 0)
        && renderContainerProgress(bulkCreation.progress, addingLabel(bulkCreation.containerType))}
      {bulkCreation?.resultMessage && !bulkCreation.progress?.inProgress && (
        <Alert
          {...alertProps}
          severity="success"
          title={bulkCreation.resultMessage}
          // As the message of a single creation: the objects added can be removed from the container
          action={bulkCreation.onUndo && (
            <Button
              variant="secondary"
              size="small"
              disabled={bulkCreation.undoInProgress}
              onClick={() => bulkCreation.onUndo?.()}
            >
              {t_i18n('Undo')}
            </Button>
          )}
        />
      )}
      {/* Under the line of the add it undoes, from its first removal */}
      {bulkCreation?.undoProgress && bulkCreation.undoProgress.total > 0
        && renderContainerProgress(bulkCreation.undoProgress, removingLabel(bulkCreation.containerType))}
      {bulkCreation?.undoMessage && (
        <Alert {...alertProps} severity="success" title={bulkCreation.undoMessage} />
      )}
    </>
  );

  return {
    bulkCommit,
    bulkCount: count,
    bulkCurrentCount: currentCount,
    BulkResult,
    resetBulk,
  };
}

export default useBulkCommit;

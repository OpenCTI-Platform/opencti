import React, { useContext } from 'react';
import { Box, Typography } from '@mui/material';
import { Alert, ProgressBar, Tooltip, TooltipContent } from '@filigran/design-system';
import TooltipTrigger from './common/tooltip/TooltipTrigger';
import Button from '@common/button/Button';
import { useTheme } from '@mui/material/styles';
import { useFormatter } from './i18n';
import type { Theme } from './Theme';
import { CreationFeedbackContext } from '../utils/hooks/useCreationFeedback';
import { getGraphQLResponseErrorsMessage } from '../relay/graphQLResponseErrors';

export type BulkObjectType = 'entities' | 'observables' | 'files';

/** The state of a bulk creation, as `useBulkCommit` returns it in `bulkResultProps`. */
export interface BulkResultState<V> {
  count: number;
  currentCount: number;
  inError: [V, Error][];
  type: BulkObjectType;
}

interface BulkResultProps<V> extends BulkResultState<V> {
  variablesToString: (variables: V) => string;
  // Other objects the creation made, e.g. "2 indicators created": shown once all are created
  extraResults?: string[];
}

const ContainerProgress = ({ progress, label }: { progress: { done: number; total: number; inProgress: boolean }; label: string }) => {
  const theme = useTheme<Theme>();
  // The label is shown while it runs; once done, the bar stays full under it with its count
  return (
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
};

/**
 * The result of a bulk creation: what was created or not, then, in a container's add panel, the add of the created objects
 * to the container (read from `CreationFeedbackContext`) and its Undo.
 * A component of its own, not one made by the hook: its subtree is kept across the many renders of the progress.
 */
function BulkResult<V>({ count, currentCount, inError, type, variablesToString, extraResults = [] }: BulkResultProps<V>) {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const { bulkCreation } = useContext(CreationFeedbackContext);

  const successLabel: Record<BulkObjectType, string> = {
    entities: t_i18n('entities created'),
    observables: t_i18n('observables created'),
    files: t_i18n('files imported'),
  };
  const errorLabel: Record<BulkObjectType, string> = {
    entities: t_i18n('entities not created'),
    observables: t_i18n('observables not created'),
    files: t_i18n('files not imported'),
  };

  // Shown while the created objects are added to the surrounding container (files are never added to one)
  const addingLabel = (containerType: string) => (type === 'observables'
    ? t_i18n('Observables added to the {containerType}', { values: { containerType } })
    : t_i18n('Entities added to the {containerType}', { values: { containerType } }));

  // Shown while Undo removes them from the container
  const removingLabel = (containerType: string) => (type === 'observables'
    ? t_i18n('Observables removed from the {containerType}', { values: { containerType } })
    : t_i18n('Entities removed from the {containerType}', { values: { containerType } }));

  const alertProps = { elevation: 1, style: { marginTop: theme.spacing(2) } } as const;

  return (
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
      {bulkCreation?.progress && (bulkCreation.progress.inProgress || bulkCreation.progress.total > 0) && (
        <ContainerProgress progress={bulkCreation.progress} label={addingLabel(bulkCreation.containerType)} />
      )}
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
      {bulkCreation?.undoProgress && bulkCreation.undoProgress.total > 0 && (
        <ContainerProgress progress={bulkCreation.undoProgress} label={removingLabel(bulkCreation.containerType)} />
      )}
      {bulkCreation?.undoMessage && (
        <Alert {...alertProps} severity="success" title={bulkCreation.undoMessage} />
      )}
    </>
  );
}

export default BulkResult;

import React, { ComponentProps, FunctionComponent, ReactNode, useEffect, useId, useMemo, useRef, useState } from 'react';
import { fetchQuery, useFragment, useRelayEnvironment } from 'react-relay';
import type { Subscription } from 'relay-runtime';
import {
  Button as FdsButton,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogTitle,
  IconButton,
  Menu,
  MenuContent,
  MenuItem,
  MenuTrigger,
  Text,
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from '@filigran/design-system';
import { Alert, AlertTitle, Box, CircularProgress } from '@mui/material';
import { ArrowDropDownOutlined, ArrowDropUpOutlined, ErrorOutlined, LockOpenOutlined, LockOutlined } from '@mui/icons-material';
import { Form, Formik } from 'formik';
import { WorkflowStatus_data$data, WorkflowStatus_data$key } from './__generated__/WorkflowStatus_data.graphql';
import { useFormatter } from '../../../../components/i18n';
import { CommentMode } from '../../settings/sub_types/workflow/utils';
import { workflowStatusFragment, workflowStatusStixDomainObjectFragment, workflowStatusEntityQuery, COMMENT_MAX_LENGTH } from './WorkflowStatus.graphql';
import { TransitionFormValues, useTransitionWizard } from './useTransitionWizard';
import { isBypassUser } from '../../../../utils/hooks/useGranted';
import useAuth from '../../../../utils/hooks/useAuth';
import { Close } from 'mdi-material-ui';
import useHelper from '../../../../utils/hooks/useHelper';
import useDraftContext from '../../../../utils/hooks/useDraftContext';
import { isWorkflowUiEnabledForType } from './workflowFeatureFlag';
import type { WorkflowStatusStixDomainObject_data$key } from './__generated__/WorkflowStatusStixDomainObject_data.graphql';
import type { WorkflowStatusEntityQuery } from './__generated__/WorkflowStatusEntityQuery.graphql';
import useInterval from '../../../../utils/hooks/useInterval';
import { FIVE_SECONDS } from '../../../../utils/Time';
import { useGetCurrentUserAccessRight } from '../../../../utils/authorizedMembers';
import { relayErrorHandling } from '../../../../relay/environment';
import WorkflowBypassStatus, { ItemStatusWorkflow } from './WorkflowBypassStatus';
import Button from '@common/button/Button';
import WorkflowTransitionInputs, {
  buildTransitionInputsSchema,
  EMPTY_TRANSITION_INPUT_VALUES,
  hasTransitionComment,
  WORKFLOW_TRANSITION_COMMENT_FIELD_ID,
} from './WorkflowTransitionInputs';
import { getFilterDefinitionFromFilterKeysMap, useBuildFilterKeysMapFromEntityType } from '../../../../utils/filters/filtersUtils';
import { blockingConditionKeys, parseBlockingConditions } from './blockedTransitionConditions';
import BlockedTransitionDialog from './BlockedTransitionDialog';

type BlockedTransition = NonNullable<WorkflowStatus_data$data['workflowInstance']>['blockedTransitions'][number];

const conditionKeysOf = (transition: BlockedTransition) => blockingConditionKeys(parseBlockingConditions(transition.blockingConditions));

// Names the fields a locked transition waits for; the values live in the dialog.
// Visible under a menu item; only read by screen readers next to a locked button.
// Rendered only when there are keys to name.
const BlockedTransitionSummary = ({ id, event, entityType, keys, screenReaderOnly = false }: {
  id: string;
  event: string;
  entityType: string;
  keys: string[];
  screenReaderOnly?: boolean;
}) => {
  const { t_i18n } = useFormatter();
  const filterKeysMap = useBuildFilterKeysMapFromEntityType([entityType]);
  const labels = keys.map((key) => t_i18n(getFilterDefinitionFromFilterKeysMap(key, filterKeysMap)?.label ?? key));
  const text = t_i18n('Depends on {fields} · Details', { values: { fields: labels.join(', ') } });
  if (screenReaderOnly) return <span id={id} className="sr-only">{text}</span>;
  return (
    <span
      id={id}
      data-testid={`workflow-blocked-summary-${event}`}
      style={{
        fontSize: 12,
        color: 'var(--text-default-secondary)',
        display: '-webkit-box',
        WebkitLineClamp: 2,
        WebkitBoxOrient: 'vertical',
        overflow: 'hidden',
        overflowWrap: 'anywhere',
      }}
    >
      {text}
    </span>
  );
};

// The reason only lives in a tooltip, so the trigger is a button: keyboard and screen-reader users reach it too.
const WorkflowErrorHint = ({ message, severity }: { message: string; severity: 'error' | 'warning' }) => (
  <Tooltip>
    <TooltipTrigger asChild>
      <IconButton
        size="sm"
        priority="tertiary"
        variant={severity === 'error' ? 'destructive' : 'default'}
        aria-label={message}
        icon={<ErrorOutlined color={severity} fontSize="small" />}
      />
    </TooltipTrigger>
    <TooltipContent>{message}</TooltipContent>
  </Tooltip>
);

interface WorkflowTransitionsProps {
  data: WorkflowStatus_data$key;
  entityType?: string;
}

export type WorkflowAllowedTransition = NonNullable<WorkflowStatus_data$data['workflowInstance']>['allowedTransitions'][number];

// One button per transition, coloured by its target status, instead of the "Next status" menu
export interface TransitionButtonsOptions {
  // Why the current user cannot fire the transition: its button is then disabled and explains it
  disabledReason?: (transition: WorkflowAllowedTransition) => string | undefined;
  // What firing the transition does, stated in a dialog the user confirms before it runs
  effect?: (transition: WorkflowAllowedTransition) => ReactNode;
}

interface WorkflowTransitionsViewProps {
  entityId: string;
  entityNavigationId?: string | null;
  draftId?: string;
  processingCount?: number;
  workflowInstance: WorkflowStatus_data$data['workflowInstance'];
  entityType: string;
  refreshing?: boolean;
  onCompleted?: () => void;
  onFailed?: () => void;
  transitionButtons?: TransitionButtonsOptions;
  // Small next to an entity status chip, default next to the other draft toolbar buttons
  buttonSize?: ComponentProps<typeof Button>['size'];
  // The blocked dialog offers "Edit <entity type>" only for an entity's own transitions
  allowEntityEdition?: boolean;
}

const WorkflowTransitionsView: FunctionComponent<WorkflowTransitionsViewProps> = ({
  entityId,
  entityNavigationId,
  draftId,
  processingCount = 0,
  workflowInstance,
  entityType,
  refreshing = false,
  onCompleted,
  onFailed,
  transitionButtons,
  buttonSize,
  allowEntityEdition = false,
}) => {
  const { t_i18n } = useFormatter();
  const { isFeatureEnable } = useHelper();
  const [menuOpen, setMenuOpen] = useState(false);
  const [blockedDialog, setBlockedDialog] = useState<BlockedTransition | null>(null);
  const nextStatusRef = useRef<HTMLButtonElement>(null);
  const summaryIdPrefix = useId();
  // Whatever opened the blocked dialog: "Next status" for a menu item, the locked button itself in the button row.
  const blockedDialogOpenerRef = useRef<HTMLElement | null>(null);
  const openBlockedDialog = (transition: BlockedTransition, opener: HTMLElement | null) => {
    blockedDialogOpenerRef.current = opener;
    setBlockedDialog(transition);
  };
  // The dialog takes focus as the menu closes: the menu must not hand it back to "Next status".
  const openingDialogFromMenu = useRef(false);
  const actionsRef = useRef<HTMLDivElement>(null);
  const { me } = useAuth();
  const isBypass = isBypassUser(me);

  const isPending = workflowInstance?.pendingStatus === 'pending';
  const isError = workflowInstance?.pendingStatus === 'error';
  const {
    wizard,
    setWizard,
    canBypassMandatoryFields,
    approving: submitting,
    clearing,
    handleTransition,
    handleApplyWizard,
    handleClear,
    notifyBackgroundTransitionComplete,
  } = useTransitionWizard({ entityId, entityNavigationId, draftId, isPending, onCompleted, onFailed });
  const approving = submitting || refreshing;

  const pendingTransition = workflowInstance?.pendingTransition ?? null;

  const prevIsPendingRef = useRef<boolean>(isPending);
  const prevPendingTransitionRef = useRef(pendingTransition);
  useEffect(() => {
    const wasJustPending = prevIsPendingRef.current && !isPending;
    if (draftId && wasJustPending && !isError && workflowInstance?.currentState === prevPendingTransitionRef.current?.toState) {
      const hadValidateDraft = prevPendingTransitionRef.current?.syncActions?.some((action) => action.type === 'validateDraft');
      if (hadValidateDraft) {
        notifyBackgroundTransitionComplete();
      }
    }
    prevIsPendingRef.current = isPending;
    prevPendingTransitionRef.current = pendingTransition;
  });

  // Parsing a condition allocates ids for every filter: once per change of the
  // blocked transitions, not on every poll, and for the menu even while it is closed.
  const blockedConditionKeys = useMemo(
    () => (workflowInstance?.blockedTransitions ?? []).map(conditionKeysOf),
    [workflowInstance?.blockedTransitions],
  );

  if (!workflowInstance || !isWorkflowUiEnabledForType(entityType, isFeatureEnable)) {
    return null;
  }

  if (isPending) {
    const totalExpected = pendingTransition?.asyncActions.reduce((sum, action) => sum + (action.expectedCount ?? 0), 0) ?? 0;
    const totalProcessed = pendingTransition?.asyncActions.reduce((sum, action) => sum + (action.processedCount ?? 0), 0) ?? 0;
    return (
      <>
        <Box data-testid="workflow-transitions-pending" sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <Text as="span" variant="content-compact" className="whitespace-nowrap">
            {pendingTransition?.event}
          </Text>
          {totalExpected > 0 && (
            <Text as="span" variant="content-compact" className="whitespace-nowrap text-default-secondary">
              {totalProcessed} / {totalExpected}
            </Text>
          )}
          <CircularProgress size={14} thickness={5} />
          {isBypass && (
            <Button
              variant="secondary"
              size="small"
              onClick={handleClear}
              disabled={clearing || approving}
              startIcon={<Close fontSize="small" />}
            >
              {t_i18n('Clear')}
            </Button>
          )}
        </Box>
      </>
    );
  }

  if (isError) {
    return (
      <>
        <Box data-testid="workflow-transitions-error" sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <WorkflowErrorHint
            severity="error"
            message={workflowInstance.pendingError ?? t_i18n('One or more async workflow actions failed')}
          />
          <Text as="span" variant="content-compact" style={{ color: 'var(--text-input-error)' }}>
            {t_i18n('Transition failed')}
          </Text>
          {isBypass && (
            <Tooltip>
              <TooltipTrigger asChild>
                <span>
                  <Button
                    variant="secondary"
                    size="small"
                    onClick={handleClear}
                    disabled={clearing || approving}
                    startIcon={<LockOpenOutlined fontSize="small" />}
                  >
                    {t_i18n('Clear')}
                  </Button>
                </span>
              </TooltipTrigger>
              <TooltipContent>{t_i18n('Force-unlock this transition (admin only). The background task will be orphaned.')}</TooltipContent>
            </Tooltip>
          )}
        </Box>
      </>
    );
  }

  // An external write kept the entity Status off the workflow without any transition running.
  const divergence = workflowInstance.pendingError ? (
    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
      <WorkflowErrorHint severity="warning" message={workflowInstance.pendingError} />
      <Text as="span" variant="content-compact" className="whitespace-nowrap">
        {t_i18n('Status out of sync with the workflow')}
      </Text>
      {isBypass && (
        <Button
          variant="secondary"
          size="small"
          onClick={handleClear}
          disabled={clearing || approving}
          startIcon={<Close fontSize="small" />}
        >
          {t_i18n('Clear')}
        </Button>
      )}
    </Box>
  ) : null;

  const blockedTransitions = workflowInstance.blockedTransitions ?? [];
  const transitionCount = workflowInstance.allowedTransitions.length + blockedTransitions.length;
  if (transitionCount === 0) {
    return divergence;
  }

  const fireTransition = (transition: WorkflowAllowedTransition) => handleTransition(
    transition.event,
    transition.actions ?? [],
    transition.comment,
    transition.requiresShareOrganizationInput,
    transition.requiresUnshareOrganizationInput,
    transition.closingReason,
    !!transitionButtons?.effect?.(transition),
  );

  const renderTransitionButton = (transition: WorkflowAllowedTransition) => {
    if (!transitionButtons) {
      return (
        <Button
          key={transition.event}
          variant="primary"
          size={buttonSize}
          onClick={() => fireTransition(transition)}
          disabled={approving || clearing || !!wizard}
        >
          {transition.event}
        </Button>
      );
    }
    const color = transition.toStatus?.template?.color;
    const disabledReason = transitionButtons.disabledReason?.(transition);
    const button = (
      <FdsButton
        key={transition.event}
        priority="secondary"
        style={color ? { color, borderColor: color } : undefined}
        onClick={() => fireTransition(transition)}
        disabled={approving || clearing || !!wizard || !!disabledReason}
      >
        {transition.event}
      </FdsButton>
    );
    if (!disabledReason) return button;
    return (
      <Tooltip key={transition.event}>
        <TooltipTrigger asChild>
          <span>{button}</span>
        </TooltipTrigger>
        <TooltipContent>{disabledReason}</TooltipContent>
      </Tooltip>
    );
  };

  return (
    <>
      <Box ref={actionsRef} data-testid="workflow-transitions-actions" sx={{ display: 'contents' }}>
        {!transitionButtons && transitionCount > 1 ? (
          <Menu open={menuOpen} onOpenChange={setMenuOpen}>
            <MenuTrigger asChild>
              <Button
                ref={nextStatusRef}
                size={buttonSize}
                disabled={approving || clearing || !!wizard}
                endIcon={!menuOpen ? (<ArrowDropDownOutlined />) : (<ArrowDropUpOutlined />)}
              >
                {t_i18n('Next status')}
              </Button>
            </MenuTrigger>
            <MenuContent
              align="start"
              sideOffset={6}
              style={{ minWidth: 'var(--radix-dropdown-menu-trigger-width)', maxWidth: 'calc(100vw - 32px)' }}
              onCloseAutoFocus={(e) => {
                if (!openingDialogFromMenu.current) return;
                openingDialogFromMenu.current = false;
                e.preventDefault();
              }}
            >
              {workflowInstance.allowedTransitions.map((transition) => {
                const actionCount = transition.actions?.length ?? 0;
                return (
                  <MenuItem
                    key={transition.event}
                    disabled={approving || clearing || !!wizard}
                    onSelect={() => fireTransition(transition)}
                    style={{ display: 'flex', justifyContent: 'space-between', gap: 16, height: 'auto', minHeight: 36, whiteSpace: 'normal' }}
                    endIcon={actionCount > 0 ? (
                      <span style={{ fontSize: 12, color: 'var(--text-default-secondary)', whiteSpace: 'nowrap' }}>
                        (+{actionCount} {t_i18n(actionCount === 1 ? 'action required' : 'actions required')})
                      </span>
                    ) : undefined}
                  >
                    <span style={{ overflowWrap: 'anywhere' }}>{transition.event}</span>
                  </MenuItem>
                );
              })}
              {blockedTransitions.map((transition, index) => {
                const keys = blockedConditionKeys[index] ?? [];
                const summaryId = `${summaryIdPrefix}-blocked-${index}`;
                return (
                // Focusable and clickable so the reason can be read; it opens the dialog and never fires the transition.
                // The event stays its accessible name; the summary is its description.
                  <MenuItem
                    key={transition.event}
                    data-testid={`workflow-blocked-transition-${transition.event}`}
                    aria-disabled="true"
                    aria-label={transition.event}
                    // The summary is not rendered without conditions: no description then
                    aria-describedby={keys.length > 0 ? summaryId : undefined}
                    onSelect={() => {
                      openingDialogFromMenu.current = true;
                      openBlockedDialog(transition, nextStatusRef.current);
                    }}
                    style={{ height: 'auto', minHeight: 36, whiteSpace: 'normal', alignItems: 'flex-start', color: 'var(--text-default-secondary)' }}
                    startIcon={<LockOutlined fontSize="small" />}
                  >
                    <span style={{ display: 'flex', flexDirection: 'column', minWidth: 0 }}>
                      <span style={{ overflowWrap: 'anywhere' }}>{transition.event}</span>
                      {keys.length > 0 && <BlockedTransitionSummary id={summaryId} event={transition.event} entityType={entityType} keys={keys} />}
                    </span>
                  </MenuItem>
                );
              })}
            </MenuContent>
          </Menu>
        ) : (
          <>
            {workflowInstance.allowedTransitions.map(renderTransitionButton)}
            {blockedTransitions.map((transition, index) => {
              const keys = blockedConditionKeys[index] ?? [];
              const summaryId = `${summaryIdPrefix}-blocked-${index}`;
              // Locked, not disabled: it stays focusable and clickable to explain why.
              const lockedProps = {
                'data-testid': `workflow-blocked-transition-${transition.event}`,
                'aria-disabled': true,
                'aria-describedby': keys.length > 0 ? summaryId : undefined,
                startIcon: <LockOutlined fontSize="small" />,
                style: { color: 'var(--text-default-secondary)' },
                onClick: (e: React.MouseEvent<HTMLElement>) => openBlockedDialog(transition, e.currentTarget),
              };
              return (
                <React.Fragment key={transition.event}>
                  {transitionButtons ? (
                    <FdsButton priority="secondary" {...lockedProps}>
                      {transition.event}
                    </FdsButton>
                  ) : (
                    <Button variant="secondary" size={buttonSize} {...lockedProps}>
                      {transition.event}
                    </Button>
                  )}
                  {keys.length > 0 && <BlockedTransitionSummary id={summaryId} event={transition.event} entityType={entityType} keys={keys} screenReaderOnly />}
                </React.Fragment>
              );
            })}
          </>
        )}
        {/* After the buttons, so that it wraps under them instead of pushing them to a new line */}
        {divergence}
      </Box>
      {wizard && (
        <Formik<TransitionFormValues>
          initialValues={EMPTY_TRANSITION_INPUT_VALUES}
          validationSchema={buildTransitionInputsSchema(wizard, canBypassMandatoryFields, t_i18n)}
          onSubmit={handleApplyWizard}
          validateOnMount
        >
          {({ values, isSubmitting, isValid }) => {
            const disabled = isSubmitting || approving || clearing;
            const missingComment = wizard.commentMode === CommentMode.required && !canBypassMandatoryFields && !values.comment.trim();
            // Radix gives every DialogDescription the same id, so each prompt (closing reason, validation, confirmation) uses it only when no other prompt precedes it.
            const showComment = hasTransitionComment(wizard.commentMode);
            const wizardTransition = workflowInstance.allowedTransitions.find((transition) => transition.event === wizard.event);
            const targetStatus = wizardTransition?.toStatus;
            const effect = wizardTransition && transitionButtons?.effect?.(wizardTransition);
            return (
              <Dialog
                open
                onOpenChange={(open) => {
                  if (!open && !disabled) setWizard(null);
                }}
              >
                <DialogContent
                  // Radix focuses the first focusable element on open, which is the
                  // close button: when there is a comment to write (sometimes
                  // mandatory, the only action of this step), it gets the focus.
                  // TextareaField does not forward a ref, so it is found by id.
                  onOpenAutoFocus={(event) => {
                    const commentField = document.getElementById(WORKFLOW_TRANSITION_COMMENT_FIELD_ID);
                    if (commentField) {
                      event.preventDefault();
                      commentField.focus();
                    }
                  }}
                >
                  <DialogTitle className="flex flex-col gap-6">
                    <Text variant="title-md">{wizard.event}</Text>

                    {targetStatus && (
                      <div className="flex items-center gap-1">
                        <Text as="span" variant="content-compact-medium">{t_i18n('Transitioning to')}</Text>
                        <ItemStatusWorkflow status={targetStatus} />
                      </div>
                    )}
                  </DialogTitle>
                  <Form noValidate className="flex flex-col gap-6 min-h-0">
                    <DialogBody style={{ margin: 'calc(var(--spacing) * -1)', padding: 'var(--spacing)' }}>
                      <Box className="flex flex-col gap-6">
                        <WorkflowTransitionInputs
                          requirements={wizard}
                          canBypassMandatoryFields={canBypassMandatoryFields}
                          commentLength={values.comment.length}
                          disabled={disabled}
                          renderCommentPrompt={(prompt) => <DialogDescription className="flex flex-col gap-2">{prompt}</DialogDescription>}
                        />
                        {effect && (showComment ? <Text variant="content-base">{effect}</Text> : <DialogDescription>{effect}</DialogDescription>)}
                        {wizard.requiresValidation && (
                          <>
                            {showComment || effect ? (
                              <Text variant="content-base">{t_i18n('Do you want to approve this draft and send it to ingestion?')}</Text>
                            ) : (
                              <DialogDescription>{t_i18n('Do you want to approve this draft and send it to ingestion?')}</DialogDescription>
                            )}
                            {processingCount > 0 && (
                              <Alert severity="warning">
                                <AlertTitle>{t_i18n('Ongoing processes')}</AlertTitle>
                                {t_i18n('There are processes still running that could impact the data of the draft. '
                                  + 'By approving the draft now, the remaining changes that would have been applied by those processes will be ignored.')}
                              </Alert>
                            )}
                          </>
                        )}
                      </Box>
                    </DialogBody>
                    <DialogFooter>
                      <Button variant="secondary" onClick={() => setWizard(null)} disabled={disabled}>
                        {t_i18n('Cancel')}
                      </Button>
                      <Button type="submit" disabled={disabled || !isValid || !!missingComment || values.comment.length > COMMENT_MAX_LENGTH}>
                        {wizard.requiresValidation ? t_i18n('Approve') : t_i18n('Confirm')}
                      </Button>
                    </DialogFooter>
                  </Form>
                </DialogContent>
              </Dialog>
            );
          }}
        </Formik>
      )}
      {/* Mounted once the menu has closed: opening a modal dialog while the
          menu still holds the focus trap leaves the page unclickable. */}
      {blockedDialog && !menuOpen && (
        <BlockedTransitionDialog
          open
          onClose={() => setBlockedDialog(null)}
          event={blockedDialog.event}
          entityType={entityType}
          toStatusName={blockedDialog.toStatus?.template?.name}
          blockingConditions={blockedDialog.blockingConditions}
          returnFocusTo={blockedDialogOpenerRef}
          focusFallback={actionsRef}
          allowEntityEdition={allowEntityEdition}
        />
      )}
    </>
  );
};

export const WorkflowTransitions: FunctionComponent<WorkflowTransitionsProps> = ({ data, entityType = 'DraftWorkspace' }) => {
  const draft = useFragment<WorkflowStatus_data$key>(workflowStatusFragment, data);
  return (
    <WorkflowTransitionsView
      key={draft.id}
      entityId={draft.id}
      entityNavigationId={draft.entity_id}
      draftId={draft.id}
      processingCount={draft.processingCount}
      workflowInstance={draft.workflowInstance}
      entityType={entityType}
    />
  );
};

const WorkflowPendingPoll = ({ refresh }: { refresh: () => void }) => {
  useInterval(refresh, FIVE_SECONDS, false);
  return null;
};

export const WorkflowTransitionsForEntity: FunctionComponent<{
  data: WorkflowStatusStixDomainObject_data$key;
  entityType: string;
  transitionButtons?: TransitionButtonsOptions;
  // Reload the transitions when one fails, as a concurrent change may have made them stale
  refreshOnFailure?: boolean;
}> = ({ data, entityType, transitionButtons, refreshOnFailure = false }) => {
  const entity = useFragment<WorkflowStatusStixDomainObject_data$key>(workflowStatusStixDomainObjectFragment, data);
  const environment = useRelayEnvironment();
  const { t_i18n } = useFormatter();
  const { isFeatureEnable } = useHelper();
  const { canEdit } = useGetCurrentUserAccessRight(entity.currentUserAccessRight);
  // Inside a draft only the draft's own workflow moves: the entity keeps showing its status, read only.
  const draftContext = useDraftContext();
  const enabled = !draftContext && canEdit && isWorkflowUiEnabledForType(entityType, isFeatureEnable) && !!entity.workflowInstance;
  const request = useRef<Subscription | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [refreshFailed, setRefreshFailed] = useState(false);

  useEffect(() => {
    setRefreshing(false);
    setRefreshFailed(false);
    return () => {
      request.current?.unsubscribe();
      request.current = null;
    };
  }, [environment, entity.id, enabled]);

  const refresh = () => {
    if (!enabled || request.current) return;
    setRefreshing(true);
    setRefreshFailed(false);
    fetchQuery<WorkflowStatusEntityQuery>(environment, workflowStatusEntityQuery, { id: entity.id }, { fetchPolicy: 'network-only' }).subscribe({
      start: (subscription) => {
        request.current = subscription;
      },
      complete: () => {
        request.current = null;
        setRefreshing(false);
      },
      error: (error: Error) => {
        request.current = null;
        setRefreshing(false);
        setRefreshFailed(true);
        relayErrorHandling(error);
      },
    });
  };

  // Knowledge conditions (assignee, labels, markings, confidence...) are evaluated on the server: any edit of the
  // entity can flip one, and our own edits never come back through the subscription. The modification date moves
  // on every edit, the people ids cover the edits that Relay applies to the store before the server answers.
  const peopleKey = [entity.objectAssignee, entity.objectParticipant].map((people) => (people ?? []).map(({ id }) => id).join(',')).join('|');
  const changeKey = `${entity.updated_at ?? ''}|${peopleKey}`;
  const seenChange = useRef({ id: entity.id, key: changeKey });
  useEffect(() => {
    const seen = seenChange.current;
    seenChange.current = { id: entity.id, key: changeKey };
    if (seen.id === entity.id && seen.key !== changeKey) refresh();
  }, [entity.id, changeKey]);

  if (!enabled) return null;
  return (
    <>
      {entity.workflowInstance?.pendingStatus === 'pending' && !refreshFailed && <WorkflowPendingPoll refresh={refresh} />}
      {refreshFailed && <Button variant="secondary" onClick={refresh}>{t_i18n('Retry')}</Button>}
      <WorkflowBypassStatus key={`bypass-${entity.id}`} data={data} entityType={entityType} refreshing={refreshing} onCompleted={refresh} />
      <WorkflowTransitionsView
        key={entity.id}
        entityId={entity.id}
        workflowInstance={entity.workflowInstance}
        entityType={entityType}
        refreshing={refreshing}
        onCompleted={refresh}
        onFailed={refreshOnFailure ? refresh : undefined}
        transitionButtons={transitionButtons}
        buttonSize="small"
        allowEntityEdition
      />
    </>
  );
};

export default WorkflowTransitions;

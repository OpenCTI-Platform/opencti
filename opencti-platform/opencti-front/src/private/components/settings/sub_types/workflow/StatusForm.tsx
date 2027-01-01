import { useFormikContext } from 'formik';
import { useFormatter } from '../../../../../components/i18n';
import StatusTemplateField from '@components/common/form/StatusTemplateField';
import { WorkflowEditionFormValues } from './WorkflowEditionDrawer';
import { Box, FormControlLabel, Switch, Typography } from '@mui/material';
import { Alert, Select, SelectContent, SelectItem, SelectLabel, SelectTrigger, SelectValue, Switch as DsSwitch } from '@filigran/design-system';
import WorkflowFieldList from './WorkflowFieldList';
import {
  AUTHORIZED_MEMBERS_EXCLUSIVE_ACTIONS,
  FEATURE_NAME,
  REQUEST_ACCESS_AUTHOR_KEY,
  RequestAccessOutcome,
  withoutShareRequestedEntities,
  withShareRequestedEntitiesLast,
  WorkflowActionType,
  WorkflowDataType,
} from './utils';
import type { WorkflowScope } from '../SubTypeWorkflow';
import useEnterpriseEdition from '../../../../../utils/hooks/useEnterpriseEdition';
import EEChip from '../../../common/entreprise_edition/EEChip';
import { AUTHORIZED_MEMBERS_ENTITY_TYPES } from '../../../../../utils/authorizedMembers';
import ItemCopy from '../../../../../components/ItemCopy';

// The library Select has no empty item, so "None" is a value of its own.
const NO_OUTCOME = 'NONE';

type StatusFormProps = { entityType: string; scope?: WorkflowScope; workflowStatusIds?: Record<string, string>; usedStatusTemplateIds?: string[] };

const StatusForm = ({ entityType, scope, workflowStatusIds = {}, usedStatusTemplateIds }: StatusFormProps) => {
  const { t_i18n } = useFormatter();
  const isEnterpriseEdition = useEnterpriseEdition();
  const { values, setFieldValue } = useFormikContext<WorkflowEditionFormValues>();
  const isRequestAccess = scope === 'REQUEST_ACCESS';
  const isApprovedOutcome = isRequestAccess && values.requestAccessOutcome === 'APPROVED';
  const supportsAuthorizedMembers = AUTHORIZED_MEMBERS_ENTITY_TYPES.includes(entityType);
  const hasShareRequestedEntitiesOnEnter = values.onEnter?.some((a) => a.type === WorkflowActionType.shareRequestedEntities);
  const hasUpdateAuthorizedMembersOnEnter = values.onEnter?.some((a) => a.type === WorkflowActionType.updateAuthorizedMembers);
  const hasUpdateAuthorizedMembersOnExit = values.onExit?.some((a) => a.type === WorkflowActionType.updateAuthorizedMembers);
  const hasResetAuthorizedMembersOnEnter = values.onEnter?.some((a) => a.type === WorkflowActionType.resetAuthorizedMembers);
  const hasResetAuthorizedMembersOnExit = values.onExit?.some((a) => a.type === WorkflowActionType.resetAuthorizedMembers);

  // The Status id only exists once the template has been published for this entity type.
  // It is looked up from the template currently selected in the form, so swapping the
  // template never shows the id of the previous one.
  const selectedTemplateId = values.statusTemplate?.id;
  const workflowStatusId = selectedTemplateId ? workflowStatusIds[selectedTemplateId] : undefined;

  const handleToggleAuthorizedMembersAction = (field: 'onEnter' | 'onExit', actionType: WorkflowActionType, checked: boolean) => {
    const currentActions = values[field] ?? [];
    if (checked) {
      // Use the dynamic 'CREATORS' key (same as TransitionForm's default) rather than the
      // singular CREATOR_AUTHORIZED_CONFIG generic-option id: the latter is filtered out of
      // the AuthorizedMembersField's rendered list by isGenericOption (since showCreatorLine
      // isn't set here), making it invisible/impossible to edit or remove from the UI, and it
      // isn't a key resolveDynamicAuthorizedMembers understands server-side (only 'CREATORS' is).
      const newAction = actionType === WorkflowActionType.updateAuthorizedMembers
        ? { type: actionType, params: { authorized_members: [{ label: 'Creators', type: 'Dynamic options', value: 'CREATORS', accessRight: 'admin' as const, groupsRestriction: [] }] } }
        : { type: actionType };
      // Update and reset of authorized members contradict each other: turning one on turns the other off
      const exclusiveType = AUTHORIZED_MEMBERS_EXCLUSIVE_ACTIONS[actionType];
      const keptActions = exclusiveType ? currentActions.filter((a) => a.type !== exclusiveType) : currentActions;
      // On enter, the share action of an Approved state has to stay last.
      setFieldValue(field, field === 'onEnter' ? withShareRequestedEntitiesLast([...keptActions, newAction]) : [...keptActions, newAction]);
    } else {
      setFieldValue(field, currentActions.filter((a) => a.type !== actionType));
    }
  };

  const buildShareRequestedEntitiesAction = () => ({
    type: WorkflowActionType.shareRequestedEntities,
    params: { organizations: [{ value: REQUEST_ACCESS_AUTHOR_KEY, label: t_i18n('Author (requesting organization)') }] },
  });

  const handleToggleShareRequestedEntities = (checked: boolean) => {
    const currentActions = values.onEnter ?? [];
    if (checked) {
      setFieldValue('onEnter', [...currentActions, buildShareRequestedEntitiesAction()]);
    } else {
      setFieldValue('onEnter', currentActions.filter((a) => a.type !== WorkflowActionType.shareRequestedEntities));
    }
  };

  // Approving shares the requested entities: the action is added when missing. Any other outcome takes it back.
  const handleOutcomeChange = (value: string) => {
    const outcome = value === NO_OUTCOME ? null : value as RequestAccessOutcome;
    setFieldValue('requestAccessOutcome', outcome);
    if (outcome === 'APPROVED' && !hasShareRequestedEntitiesOnEnter) {
      setFieldValue('onEnter', [...(values.onEnter ?? []), buildShareRequestedEntitiesAction()]);
    } else if (outcome !== 'APPROVED' && hasShareRequestedEntitiesOnEnter) {
      setFieldValue('onEnter', withoutShareRequestedEntities(values.onEnter));
    }
  };

  const outcomeBookkeeping = {
    APPROVED: t_i18n('Entering this state sets the request status to Approved and notifies the applicant.'),
    DECLINED: t_i18n('Entering this state sets the request status to Declined and notifies the applicant.'),
  };

  return (
    <>
      <StatusTemplateField
        name="statusTemplate"
        label="Status"
        setFieldValue={(field, { value, label, color }) => setFieldValue(field, { id: value, name: label, color })}
        helpertext=""
        disabledTemplateIds={usedStatusTemplateIds}
      />
      {selectedTemplateId && (
        <Box data-testid="workflow-status-id" sx={{ display: 'flex', flexDirection: 'column', gap: 0.5, marginTop: 1 }}>
          <Typography variant="h6">{t_i18n('Status ID')}</Typography>
          {workflowStatusId
            ? <ItemCopy content={workflowStatusId} variant="inLine" />
            : <Typography variant="body2" color="text.secondary">{t_i18n('Available after publish')}</Typography>}
        </Box>
      )}
      {isRequestAccess && (
        <Box data-testid="workflow-status-outcome-container" sx={{ display: 'flex', flexDirection: 'column', gap: 1, marginTop: 1 }}>
          <Select value={values.requestAccessOutcome ?? NO_OUTCOME} onValueChange={handleOutcomeChange}>
            <SelectLabel>{t_i18n('Request outcome')}</SelectLabel>
            <SelectTrigger className="w-full" aria-label={t_i18n('Request outcome')} data-testid="workflow-status-outcome-select">
              <SelectValue />
            </SelectTrigger>
            <SelectContent aria-label={t_i18n('Request outcome')}>
              <SelectItem value={NO_OUTCOME}>{t_i18n('None')}</SelectItem>
              <SelectItem value="APPROVED">{t_i18n('Approved')}</SelectItem>
              <SelectItem value="DECLINED">{t_i18n('Declined')}</SelectItem>
            </SelectContent>
          </Select>
          {values.requestAccessOutcome && (
            <Alert severity="info" title={outcomeBookkeeping[values.requestAccessOutcome]} data-testid="workflow-status-outcome-bookkeeping" />
          )}
        </Box>
      )}
      {(supportsAuthorizedMembers || isApprovedOutcome) && (
        <Box data-testid="workflow-status-onenter-actions-container" sx={{ display: 'flex', flexDirection: 'column', gap: 1, marginTop: 1 }}>
          <Typography variant="h6">
            {t_i18n('On enter actions')} <EEChip feature={t_i18n(FEATURE_NAME)} />
          </Typography>
          {supportsAuthorizedMembers && (
            <>
              <FormControlLabel
                control={(
                  <Switch
                    checked={hasUpdateAuthorizedMembersOnEnter}
                    disabled={!isEnterpriseEdition}
                    onChange={(e) => handleToggleAuthorizedMembersAction('onEnter', WorkflowActionType.updateAuthorizedMembers, e.target.checked)}
                    data-testid="workflow-status-onenter-authorized-members-toggle"
                  />
                )}
                label={t_i18n('Update authorized members on enter')}
              />
              <FormControlLabel
                control={(
                  <Switch
                    checked={hasResetAuthorizedMembersOnEnter}
                    disabled={!isEnterpriseEdition}
                    onChange={(e) => handleToggleAuthorizedMembersAction('onEnter', WorkflowActionType.resetAuthorizedMembers, e.target.checked)}
                    data-testid="workflow-status-onenter-reset-authorized-members-toggle"
                  />
                )}
                label={t_i18n('Remove access restriction on enter')}
              />
              {hasUpdateAuthorizedMembersOnEnter && <WorkflowFieldList name={WorkflowDataType.onEnter} actionType={WorkflowActionType.updateAuthorizedMembers} />}
            </>
          )}
          {isApprovedOutcome && (
            <>
              <DsSwitch
                label={t_i18n('Share requested entities on enter')}
                checked={hasShareRequestedEntitiesOnEnter}
                // Publishing refuses an Approved state without the share action: it stays on while the outcome is Approved
                disabled={!isEnterpriseEdition || hasShareRequestedEntitiesOnEnter}
                onCheckedChange={handleToggleShareRequestedEntities}
                data-testid="workflow-status-onenter-share-requested-entities-toggle"
              />
              {isEnterpriseEdition && hasShareRequestedEntitiesOnEnter && (
                <Typography variant="caption" color="text.secondary" data-testid="workflow-status-onenter-share-requested-entities-helper">
                  {t_i18n('An Approved state always shares the requested entities. Change the request outcome to turn this off.')}
                </Typography>
              )}
              {hasShareRequestedEntitiesOnEnter && <WorkflowFieldList name={WorkflowDataType.onEnter} actionType={WorkflowActionType.shareRequestedEntities} />}
            </>
          )}
        </Box>
      )}
      {supportsAuthorizedMembers && (
        <Box data-testid="workflow-status-onexit-actions-container" sx={{ display: 'flex', flexDirection: 'column', gap: 1, marginTop: 1 }}>
          <Typography variant="h6">
            {t_i18n('On exit actions')} <EEChip feature={t_i18n(FEATURE_NAME)} />
          </Typography>
          <FormControlLabel
            control={(
              <Switch
                checked={hasUpdateAuthorizedMembersOnExit}
                disabled={!isEnterpriseEdition}
                onChange={(e) => handleToggleAuthorizedMembersAction('onExit', WorkflowActionType.updateAuthorizedMembers, e.target.checked)}
                data-testid="workflow-status-onexit-authorized-members-toggle"
              />
            )}
            label={t_i18n('Update authorized members on exit')}
          />
          <FormControlLabel
            control={(
              <Switch
                checked={hasResetAuthorizedMembersOnExit}
                disabled={!isEnterpriseEdition}
                onChange={(e) => handleToggleAuthorizedMembersAction('onExit', WorkflowActionType.resetAuthorizedMembers, e.target.checked)}
                data-testid="workflow-status-onexit-reset-authorized-members-toggle"
              />
            )}
            label={t_i18n('Remove access restriction on exit')}
          />
          {hasUpdateAuthorizedMembersOnExit && <WorkflowFieldList name={WorkflowDataType.onExit} actionType={WorkflowActionType.updateAuthorizedMembers} />}
        </Box>
      )}
    </>
  );
};

export default StatusForm;

import { graphql } from 'react-relay';
import Button from '@common/button/Button';
import { useFormatter } from '../../../../../components/i18n';
import useApiMutation from '../../../../../utils/hooks/useApiMutation';
import useHelper from '../../../../../utils/hooks/useHelper';
import { APP_BASE_PATH } from '../../../../../relay/environment';
import ConfigPresetPartialImportDialog from '../../config_preset/import/partial/ConfigPresetPartialImportDialog';
import useConfigPresetPartialImportAccess from '../../config_preset/import/partial/useConfigPresetPartialImportAccess';
import useConfigPresetExportAccess from '../../config_preset/export/useConfigPresetExportAccess';
import type { WorkflowScope } from '../SubTypeWorkflow';
import { WorkflowConfigPresetActionsExportMutation } from './__generated__/WorkflowConfigPresetActionsExportMutation.graphql';

export const WORKFLOWS_CONFIG_PRESET_TYPE = 'workflows';

const workflowConfigPresetActionsExportMutation = graphql`
  mutation WorkflowConfigPresetActionsExportMutation($selections: [ConfigPresetSelectionInput!]!) {
    configPresetExport(selections: $selections) {
      id
    }
  }
`;

export const workflowConfigPresetItemId = (entityType: string, scope: WorkflowScope) => (scope === 'REQUEST_ACCESS' ? `${entityType}.request_access` : entityType);

const useCanImportWorkflow = () => {
  const { isFeatureEnable } = useHelper();
  return useConfigPresetPartialImportAccess() && isFeatureEnable('CONFIG_PRESET_V2');
};

interface WorkflowConfigPresetActionsProps {
  entityType: string;
  scope: WorkflowScope;
  hasPublishedVersion: boolean;
  onImport: () => void;
}

const WorkflowConfigPresetActions = ({ entityType, scope, hasPublishedVersion, onImport }: WorkflowConfigPresetActionsProps) => {
  const { t_i18n } = useFormatter();
  const { isFeatureEnable } = useHelper();
  const canExport = useConfigPresetExportAccess() && isFeatureEnable('CONFIG_PRESET_V2');
  const canImport = useCanImportWorkflow();
  const [commitExport, exporting] = useApiMutation<WorkflowConfigPresetActionsExportMutation>(workflowConfigPresetActionsExportMutation);

  const exportWorkflow = () => {
    commitExport({
      variables: { selections: [{ type: WORKFLOWS_CONFIG_PRESET_TYPE, items: [workflowConfigPresetItemId(entityType, scope)] }] },
      onCompleted: (response) => {
        window.location.href = `${APP_BASE_PATH}/storage/get/${encodeURIComponent(response.configPresetExport.id)}`;
      },
    });
  };

  return (
    <>
      {canExport && (
        <Button variant="secondary" onClick={exportWorkflow} disabled={exporting || !hasPublishedVersion} title={t_i18n('Export the published workflow')}>
          {t_i18n('Export')}
        </Button>
      )}
      {canImport && (
        <Button variant="secondary" onClick={onImport} title={t_i18n('Import a workflow')}>
          {t_i18n('Import')}
        </Button>
      )}
    </>
  );
};

interface WorkflowConfigPresetImportDialogProps {
  open: boolean;
  entityType: string;
  onClose: () => void;
  onImported: () => void;
}

// Rendered apart from the buttons: the import can switch the canvas between its empty and filled panels, which must not close it
export const WorkflowConfigPresetImportDialog = ({ open, entityType, onClose, onImported }: WorkflowConfigPresetImportDialogProps) => {
  const { t_i18n } = useFormatter();
  if (!useCanImportWorkflow()) return null;
  return (
    <ConfigPresetPartialImportDialog
      open={open}
      onClose={onClose}
      title={t_i18n('Import a workflow')}
      type={WORKFLOWS_CONFIG_PRESET_TYPE}
      scope={entityType}
      itemsLabel={t_i18n('workflows')}
      onBundleImported={onImported}
    />
  );
};

export default WorkflowConfigPresetActions;

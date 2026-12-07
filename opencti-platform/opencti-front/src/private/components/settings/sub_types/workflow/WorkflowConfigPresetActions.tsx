import { useState } from 'react';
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

interface WorkflowConfigPresetActionsProps {
  entityType: string;
  scope: WorkflowScope;
  hasPublishedVersion: boolean;
  onImported: () => void;
}

const WorkflowConfigPresetActions = ({ entityType, scope, hasPublishedVersion, onImported }: WorkflowConfigPresetActionsProps) => {
  const { t_i18n } = useFormatter();
  const { isFeatureEnable } = useHelper();
  const isWorkflowPresetEnabled = isFeatureEnable('CONFIG_PRESET_V2');
  const canExport = useConfigPresetExportAccess() && isWorkflowPresetEnabled;
  const canImport = useConfigPresetPartialImportAccess() && isWorkflowPresetEnabled;
  const [importDialogOpen, setImportDialogOpen] = useState(false);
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
        <>
          <Button variant="secondary" onClick={() => setImportDialogOpen(true)} title={t_i18n('Import a workflow')}>
            {t_i18n('Import')}
          </Button>
          <ConfigPresetPartialImportDialog
            open={importDialogOpen}
            onClose={() => setImportDialogOpen(false)}
            title={t_i18n('Import a workflow')}
            type={WORKFLOWS_CONFIG_PRESET_TYPE}
            scope={entityType}
            itemsLabel={t_i18n('workflows')}
            onBundleImported={onImported}
          />
        </>
      )}
    </>
  );
};

export default WorkflowConfigPresetActions;

import type { ModuleDescriptor } from '../module-descriptor';
import { WORKFLOW_DEFINITION_DEFINITION } from './storage/workflow-definition-entity';
import { WORKFLOW_INSTANCE_DEFINITION } from './storage/workflow-instance-entity';
import workflowTypeDefs from './api/workflow.graphql';
import workflowResolvers from './api/workflow-resolvers';
import { WORKFLOW_STATUS_CLEANUP_MANAGER_DEFINITION } from '../../manager/workflowStatusCleanupManager';

const workflowModule: ModuleDescriptor = {
  id: 'workflow',
  dataModel: [WORKFLOW_DEFINITION_DEFINITION, WORKFLOW_INSTANCE_DEFINITION],
  graphqlSchemas: [{ schema: workflowTypeDefs, resolver: workflowResolvers }],
  managers: [WORKFLOW_STATUS_CLEANUP_MANAGER_DEFINITION],
};

export default workflowModule;

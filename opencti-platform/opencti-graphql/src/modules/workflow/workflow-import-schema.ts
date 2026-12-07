import { z } from 'zod';
import { StatusScope } from '../../generated/graphql';
import { workflowDefinitionSchema } from './workflow-validation';

export const workflowImportSchema = z.strictObject({
  target_type: z.string().trim().min(1, 'Target entity type is required'),
  scope: z.enum([StatusScope.Global, StatusScope.RequestAccess]),
  name: z.string().trim().max(255).optional(),
  definition: workflowDefinitionSchema.omit({ id: true, name: true }).passthrough(),
  // The names of the referenced entities by standard id, to name the ones the platform does not have
  references: z.record(z.string(), z.string()).optional(),
});

export type WorkflowImportConfiguration = z.infer<typeof workflowImportSchema>;

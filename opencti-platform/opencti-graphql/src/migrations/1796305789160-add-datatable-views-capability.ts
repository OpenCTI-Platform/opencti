import { logMigration } from '../config/conf';
import { executionContext, SYSTEM_USER } from '../utils/access';
import { fullEntitiesList } from '../database/middleware-loader';
import { createRelation } from '../database/middleware';
import { ENTITY_TYPE_CAPABILITY, ENTITY_TYPE_ROLE } from '../schema/internalObject';
import { roleCapabilities } from '../modules/user/user-domain';
import { generateStandardId } from '../schema/identifier';
import { createCapabilities } from '../database/data-initialization';
import { SHARE_DATATABLE_VIEWS_CAPABILITY } from '../schema/capabilities';
import type { BasicCapabilityEntity } from '../types/store';

const message = '[MIGRATION] Add KNOWLEDGE_KNSHAREDATATABLEVIEWS capability and grant to roles with KNOWLEDGE';
const CAPABILITY_NAME = 'KNOWLEDGE_KNSHAREDATATABLEVIEWS';

export const up = async (next: (error?: Error) => void) => {
  const startTime = Date.now();
  logMigration.info(`${message} > started`);

  const context = executionContext('migration');

  // 1. Create the capability
  await createCapabilities(context, [SHARE_DATATABLE_VIEWS_CAPABILITY], 'KNOWLEDGE_');

  // 2. Grant it to every existing role that has the KNOWLEDGE capability and does not have it yet
  const roles = await fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_ROLE], {});
  const capabilityId = generateStandardId(ENTITY_TYPE_CAPABILITY, { name: CAPABILITY_NAME });
  let granted = 0;
  for (let i = 0; i < roles.length; i += 1) {
    const roleId = roles[i].id;
    const capabilities = await roleCapabilities(context, SYSTEM_USER, roleId) as BasicCapabilityEntity[];
    const hasKnowledgeCapability = capabilities.some((capability) => capability.name === 'KNOWLEDGE');
    const hasCapability = capabilities.some((capability) => capability.name === CAPABILITY_NAME);
    if (hasKnowledgeCapability && !hasCapability) {
      await createRelation(context, SYSTEM_USER, { fromId: roleId, toId: capabilityId, relationship_type: 'has-capability' });
      granted += 1;
    }
    logMigration.info(`${message} > processed ${i + 1}/${roles.length} roles`);
  }

  logMigration.info(`${message} > done in ${Date.now() - startTime} ms, granted to ${granted} roles`);
  next();
};

export const down = async (next: (error?: Error) => void) => {
  next();
};

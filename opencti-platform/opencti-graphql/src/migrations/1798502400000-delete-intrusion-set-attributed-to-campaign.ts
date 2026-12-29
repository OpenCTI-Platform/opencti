import { logMigration } from '../config/conf';
import { elDeleteByQueryForMigration } from '../database/engine';
import { deleteElementById } from '../database/middleware';
import { fullRelationsList } from '../database/middleware-loader';
import { REL_EXTENDED, stixCoreRelationshipsMapping } from '../database/stix';
import { READ_INDEX_DRAFT_OBJECTS } from '../database/utils';
import { DRAFT_OPERATION_DELETE, DRAFT_OPERATION_DELETE_LINKED } from '../modules/draftWorkspace/draftOperations';
import { ENTITY_TYPE_CAMPAIGN, ENTITY_TYPE_INTRUSION_SET } from '../schema/stixDomainObject';
import { RELATION_ATTRIBUTED_TO } from '../schema/stixCoreRelationship';
import type { BasicStoreRelation } from '../types/store';
import { executionContext, SYSTEM_USER } from '../utils/access';

const message = '[MIGRATION] Delete "Intrusion Set attributed to Campaign" relationships';

const relationsToDelete = { fromTypes: [ENTITY_TYPE_INTRUSION_SET], toTypes: [ENTITY_TYPE_CAMPAIGN] };

const connectionQuery = (role: string, type: string) => ({
  nested: {
    path: 'connections',
    query: {
      bool: {
        must: [
          { term: { 'connections.role.keyword': { value: role } } },
          { term: { 'connections.types.keyword': { value: type } } },
        ],
      },
    },
  },
});

// Relationships created in a draft only exist there, and drafts hold their own copy of the live ones.
const deleteInDrafts = async () => {
  const context = executionContext('migration');
  const relations = await fullRelationsList<BasicStoreRelation>(context, SYSTEM_USER, RELATION_ATTRIBUTED_TO, {
    ...relationsToDelete,
    indices: [READ_INDEX_DRAFT_OBJECTS],
    includeDeletedInDraft: true,
  });
  const deletedInDraft = [DRAFT_OPERATION_DELETE, DRAFT_OPERATION_DELETE_LINKED];
  const remaining = relations.filter((relation) => !deletedInDraft.includes(relation.draft_change?.draft_operation as string));
  for (let index = 0; index < remaining.length; index += 1) {
    const { internal_id: id, draft_ids: draftIds } = remaining[index];
    // Deleted in the context of the draft to also clean what points to the relationship in this draft
    const draftContext = executionContext('migration', SYSTEM_USER, draftIds?.[0]);
    await deleteElementById(draftContext, SYSTEM_USER, id, RELATION_ATTRIBUTED_TO);
    logMigration.info(`${message} > ${index + 1}/${remaining.length} deleted in drafts`);
  }
};

const deleteLive = async () => {
  const context = executionContext('migration');
  const relations = await fullRelationsList<BasicStoreRelation>(context, SYSTEM_USER, RELATION_ATTRIBUTED_TO, relationsToDelete);
  for (let index = 0; index < relations.length; index += 1) {
    // Deleted through the middleware to publish the events (streams, rules) and to clean what points to the relationship.
    // Permanent deletion: a relationship restored from the trash would be invalid.
    await deleteElementById(context, SYSTEM_USER, relations[index].internal_id, RELATION_ATTRIBUTED_TO, { forceDelete: true });
    logMigration.info(`${message} > ${index + 1}/${relations.length} deleted`);
  }
};

// The relationship is not in the schema anymore, but publishing its deletion converts it to STIX, which requires it.
const withRemovedRelationshipDeclared = async (callback: () => Promise<void>) => {
  const key = `${ENTITY_TYPE_INTRUSION_SET}_${ENTITY_TYPE_CAMPAIGN}`;
  stixCoreRelationshipsMapping[key] = [{ name: RELATION_ATTRIBUTED_TO, type: REL_EXTENDED }];
  try {
    await callback();
  } finally {
    delete stixCoreRelationshipsMapping[key];
  }
};

// STIX only defines "Campaign attributed to Intrusion Set", the opposite direction is no longer allowed.
export const up = async (next: () => void) => {
  logMigration.info(`${message} > started`);
  await withRemovedRelationshipDeclared(async () => {
    await deleteInDrafts();
    await deleteLive();
  });
  // A draft keeps a marker of what it deletes: validating it would replay the deletion of a relationship that no longer exists
  await elDeleteByQueryForMigration(`${message} > cleaning drafts`, [READ_INDEX_DRAFT_OBJECTS], {
    query: {
      bool: {
        must: [
          { term: { 'entity_type.keyword': { value: RELATION_ATTRIBUTED_TO } } },
          connectionQuery(`${RELATION_ATTRIBUTED_TO}_from`, ENTITY_TYPE_INTRUSION_SET),
          connectionQuery(`${RELATION_ATTRIBUTED_TO}_to`, ENTITY_TYPE_CAMPAIGN),
        ],
      },
    },
  });
  logMigration.info(`${message} > done`);
  next();
};

export const down = async (next: () => void) => {
  next();
};

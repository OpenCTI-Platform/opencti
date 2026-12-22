import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, getAuthUser, testContext, USER_EDITOR, USER_PARTICIPATE } from '../../utils/testQuery';
import { queryAsAdmin, queryAsAdminWithSuccess, queryAsUserIsExpectedForbidden, queryAsUserWithSuccess } from '../../utils/testQueryHelper';
import { createEntity, deleteElementById, storeLoadByIdWithRefs } from '../../../src/database/middleware';
import { fullEntitiesList } from '../../../src/database/middleware-loader';
import { changeEntityType, mergeAcrossTypes } from '../../../src/database/change-type';
import { stixCoreObjectRedirectTarget, stixDomainObjectStopRedirect } from '../../../src/domain/change-type';
import { lockResources } from '../../../src/lock/master-lock';
import { generateAliasesId, generateStandardId, MARKING_TLP_RED } from '../../../src/schema/identifier';
import { ABSTRACT_STIX_CORE_OBJECT } from '../../../src/schema/general';
import { ENTITY_TYPE_CONTAINER_NOTE, ENTITY_TYPE_MALWARE, ENTITY_TYPE_TOOL } from '../../../src/schema/stixDomainObject';
import type { BasicStoreEntity, StoreEntity } from '../../../src/types/store';

const suffix = Date.now();
const createdIds = new Set<string>();

const create = async (type: string, input: Record<string, any>) => {
  const element = await createEntity(testContext, ADMIN_USER, input, type);
  createdIds.add(element.internal_id);
  return element;
};
const load = async (id: string) => await storeLoadByIdWithRefs<StoreEntity>(testContext, ADMIN_USER, id) as unknown as BasicStoreEntity & Record<string, any>;
const malwareId = (name: string) => generateStandardId(ENTITY_TYPE_MALWARE, { name });
const aliasId = (name: string) => generateAliasesId([name], { entity_type: ENTITY_TYPE_MALWARE })[0];
const toTool = (id: string) => changeEntityType(testContext, ADMIN_USER, id, { fromType: ENTITY_TYPE_MALWARE, toType: ENTITY_TYPE_TOOL });

const ABSORBED_ENTITIES = gql`
  query absorbedEntities($id: String!) {
    stixDomainObject(id: $id) {
      absorbedEntities {
        id
        entity_type
        name
        merged_at
        merged_by {
          id
        }
      }
    }
  }
`;
const STOP_REDIRECT = gql`
  mutation stopRedirect($id: ID!, $absorbedId: String!) {
    stixDomainObjectEdit(id: $id) {
      stopRedirect(absorbedId: $absorbedId) {
        id
        x_opencti_stix_ids
        absorbedEntities {
          id
        }
      }
    }
  }
`;
const REDIRECT_TARGET = gql`
  query redirectTarget($entityType: String!, $input: String!) {
    stixCoreObjectRedirectTarget(entityType: $entityType, input: $input) {
      id
      entity_type
    }
  }
`;
const targetOf = async (entityType: string, input: Record<string, any>) => {
  const result = await queryAsAdminWithSuccess({ query: REDIRECT_TARGET, variables: { entityType, input: JSON.stringify(input) } });
  return result.data?.stixCoreObjectRedirectTarget;
};

describe('RFC-OCTI-0013/TST-009 absorbed entities and stop redirect', () => {
  const name = `STR main ${suffix}`;
  const alias = `STR alias ${suffix}`;
  const otherName = `STR other ${suffix}`;
  const stixId = 'malware--6f1c2a7e-0d44-4b8a-9a35-52b1c7e9d410';
  let survivorId: string;

  beforeAll(async () => {
    const malware = await create(ENTITY_TYPE_MALWARE, { name, aliases: [alias], stix_id: stixId });
    survivorId = malware.internal_id;
    await toTool(survivorId);
    const other = await create(ENTITY_TYPE_MALWARE, { name: otherName });
    await mergeAcrossTypes(testContext, ADMIN_USER, survivorId, [other.internal_id]);
  });

  afterAll(async () => {
    const notes = await fullEntitiesList<BasicStoreEntity>(testContext, ADMIN_USER, [ENTITY_TYPE_CONTAINER_NOTE]);
    notes.filter((note) => note.attribute_abstract?.includes(`${suffix}`)).forEach((note) => createdIds.add(note.internal_id));
    for (const id of [...createdIds].reverse()) {
      await deleteElementById(testContext, ADMIN_USER, id, ABSTRACT_STIX_CORE_OBJECT, { forceDelete: true }).catch(() => {});
    }
  });

  it('lists what the survivor absorbed, to a user without the merge permission too', async () => {
    const result = await queryAsUserWithSuccess(USER_PARTICIPATE, { query: ABSORBED_ENTITIES, variables: { id: survivorId } });
    const absorbed = { entity_type: ENTITY_TYPE_MALWARE, merged_at: expect.anything(), merged_by: { id: ADMIN_USER.id } };
    expect(result.data.stixDomainObject.absorbedEntities).toEqual([
      { ...absorbed, id: malwareId(name), name },
      { ...absorbed, id: malwareId(otherName), name: otherName },
    ]);
  });

  it('names the entity a creation would land on', async () => {
    const survivor = { id: survivorId, entity_type: ENTITY_TYPE_TOOL };
    expect(await targetOf(ENTITY_TYPE_MALWARE, { name })).toEqual(survivor);
    expect(await targetOf(ENTITY_TYPE_MALWARE, { name: alias })).toEqual(survivor);
    // Not redirected: the survivor's own type, an unknown name, a type outside the groups, no name yet
    expect(await targetOf(ENTITY_TYPE_TOOL, { name })).toBeNull();
    expect(await targetOf(ENTITY_TYPE_MALWARE, { name: `STR unknown ${suffix}` })).toBeNull();
    expect(await targetOf('Report', { name })).toBeNull();
    expect(await targetOf(ENTITY_TYPE_MALWARE, { name: ' ' })).toBeNull();
    const invalid = await queryAsAdmin({ query: REDIRECT_TARGET, variables: { entityType: ENTITY_TYPE_MALWARE, input: '{' } });
    expect(invalid.errors).toHaveLength(1);
  });

  it('says nothing of a survivor the user cannot see', async () => {
    const hiddenName = `STR hidden ${suffix}`;
    const hidden = await create(ENTITY_TYPE_MALWARE, { name: hiddenName, objectMarking: [MARKING_TLP_RED] });
    await toTool(hidden.internal_id);
    const editor = await getAuthUser(USER_EDITOR.id);
    const input = JSON.stringify({ name: hiddenName });
    expect((await stixCoreObjectRedirectTarget(testContext, ADMIN_USER, ENTITY_TYPE_MALWARE, input))?.internal_id).toEqual(hidden.internal_id);
    expect(await stixCoreObjectRedirectTarget(testContext, editor, ENTITY_TYPE_MALWARE, input)).toBeNull();
  });

  it('refuses to stop a redirect without the merge permission, or with a lower confidence', async () => {
    await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, { query: STOP_REDIRECT, variables: { id: survivorId, absorbedId: malwareId(name) } });
    const weakUser = { ...ADMIN_USER, effective_confidence_level: { max_confidence: 1, overrides: [] } };
    await expect(stixDomainObjectStopRedirect(testContext, weakUser as any, survivorId, malwareId(name))).rejects.toThrow();
    expect((await load(survivorId)).absorbed_entities).toHaveLength(2);
  });

  it('refuses an entity that is not redirected here', async () => {
    await expect(stixDomainObjectStopRedirect(testContext, ADMIN_USER, survivorId, malwareId('unknown'))).rejects.toThrow('This entity is not redirected here');
  });

  it('keeps the redirect when the survivor is locked', async () => {
    const before = await load(survivorId);
    const lock = await lockResources([survivorId]);
    try {
      await expect(stixDomainObjectStopRedirect(testContext, ADMIN_USER, survivorId, malwareId(name))).rejects.toThrow('Execution timeout');
    } finally {
      await lock.unlock();
    }
    const after = await load(survivorId);
    expect(after.absorbed_entities).toEqual(before.absorbed_entities);
    expect(after.x_opencti_stix_ids).toEqual(before.x_opencti_stix_ids);
    expect(after.i_redirect_ids).toEqual(before.i_redirect_ids);
  });

  it('stops one redirect: its ids go, the next import creates a new entity, the other redirect stays', async () => {
    const result = await queryAsAdminWithSuccess({ query: STOP_REDIRECT, variables: { id: survivorId, absorbedId: malwareId(name) } });
    const stopped = result.data?.stixDomainObjectEdit.stopRedirect;
    expect(stopped.absorbedEntities).toEqual([{ id: malwareId(otherName) }]);
    const survivor = await load(survivorId);
    expect(survivor.x_opencti_stix_ids).toEqual([malwareId(otherName)]);
    expect(survivor.i_redirect_ids ?? []).not.toContain(aliasId(alias));
    // Nothing moves back
    expect(survivor.entity_type).toEqual(ENTITY_TYPE_TOOL);
    expect(survivor.aliases).toContain(alias);
    expect(await targetOf(ENTITY_TYPE_MALWARE, { name })).toBeNull();
    // Out of the stream: a platform that replays it in default synchronization keeps the redirect, and would delete the survivor
    const imported = await createEntity(testContext, ADMIN_USER, { name, aliases: [alias], stix_id: stixId }, ENTITY_TYPE_MALWARE, { publishStreamEvent: false });
    await deleteElementById(testContext, ADMIN_USER, imported.internal_id, ENTITY_TYPE_MALWARE, { publishStreamEvent: false, forceDelete: true });
    expect(imported.internal_id).not.toEqual(survivorId);
    expect(imported.entity_type).toEqual(ENTITY_TYPE_MALWARE);
    expect((await create(ENTITY_TYPE_MALWARE, { name: otherName })).internal_id).toEqual(survivorId);
  });
});

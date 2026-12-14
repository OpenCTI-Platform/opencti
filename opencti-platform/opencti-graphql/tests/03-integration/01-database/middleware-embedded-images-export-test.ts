import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Readable } from 'node:stream';
import { ADMIN_USER, getAuthUser, testContext, USER_PARTICIPATE } from '../../utils/testQuery';
import { addCity } from '../../../src/domain/city';
import { addDraftWorkspace, buildDraftValidationBundle } from '../../../src/modules/draftWorkspace/draftWorkspace-domain';
import { deleteElementById, updateAttribute } from '../../../src/database/middleware';
import { uploadToStorage } from '../../../src/database/file-storage';
import { resolveEmbeddedImagesInDescriptionFieldsForExport } from '../../../src/database/middlewareEmbeddedImages';
import { ENTITY_TYPE_LOCATION_CITY } from '../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../../../src/modules/draftWorkspace/draftWorkspace-types';
import { MARKING_TLP_AMBER_STRICT } from '../../../src/schema/identifier';
import type { AuthContext, AuthUser } from '../../../src/types/user';
import type { BasicStoreEntity } from '../../../src/types/store';

// 1x1 transparent png
const PNG_BYTES = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=', 'base64');
const DATA_IMAGE_PREFIX = 'data:image/png;base64,';

const uploadEmbeddedImage = async (context: AuthContext, entity: BasicStoreEntity, fileMarkings: string[] = []) => {
  const fileUpload = { createReadStream: () => Readable.from(PNG_BYTES), filename: 'a.png', mimeType: 'image/png' };
  await uploadToStorage(context, ADMIN_USER, `embedded/${entity.entity_type}/${entity.internal_id}`, fileUpload, {
    entity,
    file_markings: fileMarkings,
    noTriggerImport: true,
    meta: { mimetype: 'image/png' },
  });
};

const setEmbeddedImageDescription = async (context: AuthContext, entity: BasicStoreEntity) => {
  const description = `![x](embedded/${entity.entity_type}/${entity.internal_id}/a.png)`;
  await updateAttribute(context, ADMIN_USER, entity.internal_id, ENTITY_TYPE_LOCATION_CITY, [{ key: 'description', value: [description] }]);
  return description;
};

// Entities are created inside a draft: live creations would add events to the platform stream, which the stream tests count exactly.
describe('Embedded images in export and draft validation bundle', () => {
  let draftId: string;
  let contextInDraft: AuthContext;
  let cityInDraft: BasicStoreEntity;
  let description: string;
  let participateUser: AuthUser;

  beforeAll(async () => {
    participateUser = await getAuthUser(USER_PARTICIPATE.id);
    const draft = await addDraftWorkspace(testContext, ADMIN_USER, { name: 'Embedded images export draft' });
    draftId = draft.id;
    contextInDraft = { ...testContext, draft_context: draftId };
    cityInDraft = await addCity(contextInDraft, ADMIN_USER, { name: 'Embedded images export city' });
    await uploadEmbeddedImage(contextInDraft, cityInDraft, [MARKING_TLP_AMBER_STRICT]);
    description = await setEmbeddedImageDescription(contextInDraft, cityInDraft);
  });

  afterAll(async () => {
    await deleteElementById(testContext, ADMIN_USER, draftId, ENTITY_TYPE_DRAFT_WORKSPACE);
  });

  const exportDescriptionAs = async (user: AuthUser) => {
    const resolved = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      contextInDraft,
      user,
      { description },
      { entityType: cityInDraft.entity_type, entityId: cityInDraft.internal_id },
    );
    return resolved.description;
  };

  it('should inline the embedded image for a user who can access the file', async () => {
    expect(await exportDescriptionAs(ADMIN_USER)).toContain(DATA_IMAGE_PREFIX);
  });

  it('should keep the embedded URL for a user whose markings do not cover the file', async () => {
    const exported = await exportDescriptionAs(participateUser);
    expect(exported).toEqual(description);
    expect(exported).not.toContain('data:image');
  });

  it('should keep the embedded URL for a user without the knowledge capability', async () => {
    const userWithoutCapability = { ...participateUser, capabilities: [] } as unknown as AuthUser;
    expect(await exportDescriptionAs(userWithoutCapability)).toEqual(description);
  });

  it('should inline the embedded image of an entity created in the draft in the validation bundle', async () => {
    const bundle = await buildDraftValidationBundle(testContext, ADMIN_USER, draftId);
    const bundledCity = bundle.objects.find((o: any) => o.name === 'Embedded images export city') as any;
    expect(bundledCity).toBeDefined();
    expect(bundledCity.description).toContain(DATA_IMAGE_PREFIX);
  });
});

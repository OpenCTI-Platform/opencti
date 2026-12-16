import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { Readable } from 'node:stream';
import { ADMIN_USER, getAuthUser, TEST_ORGANIZATION, testContext, USER_PARTICIPATE } from '../../utils/testQuery';
import { addCity } from '../../../src/domain/city';
import { stixCoreObjectImportPush } from '../../../src/domain/stixCoreObject';
import { storeLoadById } from '../../../src/database/middleware-loader';
import { resolveDraftUpdateFiles } from '../../../src/database/draft-engine';
import { EditOperation } from '../../../src/generated/graphql';
import { addDraftWorkspace, buildDraftValidationBundle, deleteDraftWorkspace } from '../../../src/modules/draftWorkspace/draftWorkspace-domain';
import { updateAttribute } from '../../../src/database/middleware';
import { loadFile, uploadToStorage } from '../../../src/database/file-storage';
import { resolveEmbeddedImagesInDescriptionFieldsForExport, rewriteEmbeddedDataUriImagesInDescriptions } from '../../../src/database/middlewareEmbeddedImages';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import { MARKING_TLP_AMBER_STRICT } from '../../../src/schema/identifier';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import type { AuthContext, AuthUser } from '../../../src/types/user';
import type { BasicStoreEntity } from '../../../src/types/store';

// 1x1 transparent png
const PNG_BYTES = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=', 'base64');
const DATA_IMAGE_PREFIX = 'data:image/png';
const MARKED_IMAGE = 'marked.png';
const UNMARKED_IMAGE = 'unmarked.png';
const MARKED_ATTACHMENT = 'marked-attachment.png';
const UNMARKED_ATTACHMENT = 'unmarked-attachment.png';

const uploadEmbeddedImage = async (context: AuthContext, entity: BasicStoreEntity, filename: string, fileMarkings: string[] = []) => {
  const fileUpload = { createReadStream: () => Readable.from(PNG_BYTES), filename, mimeType: 'image/png' };
  await uploadToStorage(context, ADMIN_USER, `embedded/${entity.entity_type}/${entity.internal_id}`, fileUpload, {
    entity,
    file_markings: fileMarkings,
    noTriggerImport: true,
    meta: { mimetype: 'image/png' },
  });
};

// Attaches the file to the entity (x_opencti_files), as the import of a file does
const uploadAttachedFile = async (context: AuthContext, entity: BasicStoreEntity, filename: string, fileMarkings: string[] = []) => {
  const file = { createReadStream: () => Readable.from(PNG_BYTES), filename, mimetype: 'image/png', encoding: '7bit' };
  await stixCoreObjectImportPush(context, ADMIN_USER, entity.internal_id, file, { noTriggerImport: true, fileMarkings });
};

const embeddedImagesDescription = (entity: BasicStoreEntity, filenames: string[]) => {
  return filenames.map((filename) => `![x](embedded/${entity.entity_type}/${entity.internal_id}/${filename})`).join('\n');
};

const setDescription = async (context: AuthContext, entity: BasicStoreEntity, description: string) => {
  await updateAttribute(context, ADMIN_USER, entity.internal_id, entity.entity_type, [{ key: 'description', value: [description] }]);
};

const countDataImages = (text: string) => text.split(DATA_IMAGE_PREFIX).length - 1;

// Everything is created inside a draft: live creations would add events to the platform stream, which the stream tests count exactly.
describe('Embedded images in export and draft validation bundle', () => {
  let draftId: string;
  let contextInDraft: AuthContext;
  let cityInDraft: BasicStoreEntity;
  let liveEntity: BasicStoreEntity;
  let description: string;
  let participateUser: AuthUser;

  beforeAll(async () => {
    participateUser = await getAuthUser(USER_PARTICIPATE.id);
    const draft = await addDraftWorkspace(testContext, ADMIN_USER, { name: 'Embedded images export draft' });
    draftId = draft.id;
    contextInDraft = { ...testContext, draft_context: draftId };

    // Entity created in the draft, with one marked image (not covered by the participate user) and one unmarked image
    cityInDraft = await addCity(contextInDraft, ADMIN_USER, { name: 'Embedded images export city' });
    await uploadEmbeddedImage(contextInDraft, cityInDraft, MARKED_IMAGE, [MARKING_TLP_AMBER_STRICT]);
    await uploadEmbeddedImage(contextInDraft, cityInDraft, UNMARKED_IMAGE);
    // Attached files, one covered by no marking and one not covered by the markings of the participate user
    await uploadAttachedFile(contextInDraft, cityInDraft, MARKED_ATTACHMENT, [MARKING_TLP_AMBER_STRICT]);
    await uploadAttachedFile(contextInDraft, cityInDraft, UNMARKED_ATTACHMENT);
    description = embeddedImagesDescription(cityInDraft, [MARKED_IMAGE, UNMARKED_IMAGE]);
    await setDescription(contextInDraft, cityInDraft, description);

    // Existing live entity updated in the draft, with an image uploaded in the draft
    liveEntity = await storeLoadById(testContext, ADMIN_USER, TEST_ORGANIZATION.id, ENTITY_TYPE_IDENTITY_ORGANIZATION) as BasicStoreEntity;
    await uploadEmbeddedImage(contextInDraft, liveEntity, MARKED_IMAGE, [MARKING_TLP_AMBER_STRICT]);
    await uploadEmbeddedImage(contextInDraft, liveEntity, UNMARKED_IMAGE);
    await setDescription(contextInDraft, liveEntity, embeddedImagesDescription(liveEntity, [MARKED_IMAGE, UNMARKED_IMAGE]));

    // The attached files are indexed asynchronously: wait until the bundle lists them before the tests run
    await vi.waitFor(async () => {
      expect(await findBundledAttachmentNames(ADMIN_USER)).toHaveLength(2);
    }, { timeout: 8000, interval: 250 });
  });

  afterAll(async () => {
    await deleteDraftWorkspace(testContext, ADMIN_USER, draftId);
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

  it('should inline every embedded image for a user who can access the files', async () => {
    expect(countDataImages(await exportDescriptionAs(ADMIN_USER))).toBe(2);
  });

  it('should inline only the images covered by the markings of a non-admin user', async () => {
    const exported = await exportDescriptionAs(participateUser);
    expect(countDataImages(exported)).toBe(1);
    expect(exported).toContain(`embedded/City/${cityInDraft.internal_id}/${MARKED_IMAGE}`);
    expect(exported).not.toContain(`embedded/City/${cityInDraft.internal_id}/${UNMARKED_IMAGE}`);
  });

  it('should keep every embedded URL for a user without the knowledge capability, even on an unmarked file', async () => {
    const userWithoutCapability = { ...participateUser, capabilities: [] } as unknown as AuthUser;
    const exported = await exportDescriptionAs(userWithoutCapability);
    expect(exported).toEqual(description);
    expect(exported).not.toContain('data:image');
  });

  it('should inline the embedded images of an entity created in the draft in the validation bundle', async () => {
    const bundle = await buildDraftValidationBundle(testContext, ADMIN_USER, draftId);
    const bundledCity = bundle.objects.find((o: any) => o.name === 'Embedded images export city') as any;
    expect(bundledCity).toBeDefined();
    expect(countDataImages(bundledCity.description)).toBe(2);
  });

  it('should only inline the images covered by the markings of a non-admin validator in the validation bundle', async () => {
    const bundle = await buildDraftValidationBundle(testContext, participateUser, draftId);
    const bundledCity = bundle.objects.find((o: any) => o.name === 'Embedded images export city') as any;
    expect(bundledCity).toBeDefined();
    expect(countDataImages(bundledCity.description)).toBe(1);
    expect(bundledCity.description).toContain(`embedded/City/${cityInDraft.internal_id}/${MARKED_IMAGE}`);
  });

  it('should keep the markings of an inlined image when the image is stored again', async () => {
    const markedPath = `embedded/City/${cityInDraft.internal_id}/${MARKED_IMAGE}`;
    const originalFile = await loadFile(contextInDraft, ADMIN_USER, markedPath);
    expect(originalFile?.metaData.file_markings).toHaveLength(1);

    const exported = await resolveEmbeddedImagesInDescriptionFieldsForExport(
      contextInDraft,
      ADMIN_USER,
      { description: `![stricter](${markedPath})` },
      { entityType: cityInDraft.entity_type, entityId: cityInDraft.internal_id },
    );
    expect(countDataImages(exported.description)).toBe(1);
    expect(exported.description).toContain('data:image/png;marking=');

    // The entity has no marking: the stored image must keep the marking of its source file
    const payload = { description: exported.description };
    await rewriteEmbeddedDataUriImagesInDescriptions(contextInDraft, ADMIN_USER, payload, {
      entityType: cityInDraft.entity_type,
      entityId: cityInDraft.internal_id,
      entity: cityInDraft,
      fileMarkings: [],
    });
    expect(payload.description).toContain('(embedded/stricter.png)');
    const storedFile = await loadFile(contextInDraft, ADMIN_USER, `embedded/City/${cityInDraft.internal_id}/stricter.png`);
    expect(storedFile?.metaData.file_markings).toEqual(originalFile?.metaData.file_markings);
  });

  const findBundledAttachmentNames = async (user: AuthUser) => {
    const bundle = await buildDraftValidationBundle(testContext, user, draftId);
    const bundledCity = bundle.objects.find((o: any) => o.name === 'Embedded images export city') as any;
    expect(bundledCity).toBeDefined();
    const bundledFiles = bundledCity.extensions[STIX_EXT_OCTI].files ?? [];
    bundledFiles.forEach((file: any) => expect(file.data).toBeTruthy());
    return bundledFiles.map((file: any) => file.name).sort();
  };

  it('should bundle the content of every attached file for a validator who can access the files', async () => {
    expect(await findBundledAttachmentNames(ADMIN_USER)).toEqual([MARKED_ATTACHMENT, UNMARKED_ATTACHMENT]);
  });

  it('should leave out the attached files not covered by the markings of a non-admin validator', async () => {
    expect(await findBundledAttachmentNames(participateUser)).toEqual([UNMARKED_ATTACHMENT]);
  });

  const resolveAttachmentPatchNames = async (user: AuthUser) => {
    const filePaths = [MARKED_ATTACHMENT, UNMARKED_ATTACHMENT].map((filename) => `import/City/${cityInDraft.internal_id}/${filename}`);
    const patches = await resolveDraftUpdateFiles(contextInDraft, user, [{ key: 'x_opencti_files', operation: EditOperation.Add, value: filePaths }]);
    const filePatch = patches.find((patch) => patch.key === 'x_opencti_files');
    return (filePatch?.value as { name: string }[]).map((file) => file.name).sort();
  };

  it('should resolve every attached file of a draft update for a user who can access the files', async () => {
    expect(await resolveAttachmentPatchNames(ADMIN_USER)).toEqual([MARKED_ATTACHMENT, UNMARKED_ATTACHMENT]);
  });

  it('should skip the refused attached files of a draft update and resolve the others', async () => {
    expect(await resolveAttachmentPatchNames(participateUser)).toEqual([UNMARKED_ATTACHMENT]);
  });

  const findBundledLiveEntity = async (user: AuthUser) => {
    const bundle = await buildDraftValidationBundle(testContext, user, draftId);
    const bundledEntity = bundle.objects.find((o: any) => o.extensions?.[STIX_EXT_OCTI]?.id === liveEntity.internal_id) as any;
    expect(bundledEntity).toBeDefined();
    return bundledEntity;
  };

  it('should inline the embedded images of a live entity updated in the draft in the field patch', async () => {
    const bundledEntity = await findBundledLiveEntity(ADMIN_USER);
    const fieldPatch = JSON.stringify(bundledEntity.extensions[STIX_EXT_OCTI].opencti_field_patch);
    expect(countDataImages(fieldPatch)).toBe(2);
    expect(countDataImages(bundledEntity.description)).toBe(2);
  });

  it('should only inline the images covered by the markings of a non-admin validator for a live entity updated in the draft', async () => {
    const bundledEntity = await findBundledLiveEntity(participateUser);
    const fieldPatch = JSON.stringify(bundledEntity.extensions[STIX_EXT_OCTI].opencti_field_patch);
    const markedUrl = `embedded/${liveEntity.entity_type}/${liveEntity.internal_id}/${MARKED_IMAGE}`;
    expect(countDataImages(fieldPatch)).toBe(1);
    expect(fieldPatch).toContain(markedUrl);
    expect(countDataImages(bundledEntity.description)).toBe(1);
    expect(bundledEntity.description).toContain(markedUrl);
  });
});

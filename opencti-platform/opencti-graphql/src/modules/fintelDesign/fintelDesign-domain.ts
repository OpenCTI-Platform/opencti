import { Readable } from 'node:stream';
import type { AuthContext, AuthUser } from '../../types/user';
import { type EntityOptions, fullEntitiesList, pageEntitiesConnection, storeLoadById } from '../../database/middleware-loader';
import { type BasicStoreEntityFintelDesign, ENTITY_TYPE_FINTEL_DESIGN, type StoreEntityFintelDesign } from './fintelDesign-types';
import { type EditContext, type FintelDesignAddInput, FilterMode, FilterOperator, type MutationFintelDesignFieldPatchArgs } from '../../generated/graphql';
import { createEntity, deleteElementById, updateAttribute } from '../../database/middleware';
import { publishUserAction } from '../../listener/UserActionListener';
import { BUS_TOPICS } from '../../config/conf';
import { notify, setEditContext } from '../../database/redis';
import { BadUserInputError, FunctionalError } from '../../config/errors';
import { type FileUploadData, uploadToStorage } from '../../database/file-storage';
import { guessMimeType } from '../../database/file-storage';
import { ABSTRACT_INTERNAL_OBJECT } from '../../schema/general';
import { checkEnterpriseEdition } from '../../enterprise-edition/ee';
import { lockResources } from '../../lock/master-lock';
import { FINTEL_DESIGN_LOGO_FOLDER, readFintelDesignLogoUpload } from './fintelDesign-logo';

export const findById = async (context: AuthContext, user: AuthUser, id: string): Promise<BasicStoreEntityFintelDesign> => {
  await checkEnterpriseEdition(context);
  return storeLoadById(context, user, id, ENTITY_TYPE_FINTEL_DESIGN);
};

export const findFintelDesignPaginated = async (context: AuthContext, user: AuthUser, opts: EntityOptions<BasicStoreEntityFintelDesign>) => {
  await checkEnterpriseEdition(context);
  return pageEntitiesConnection<BasicStoreEntityFintelDesign>(context, user, [ENTITY_TYPE_FINTEL_DESIGN], opts);
};

// standard_id is not part of FintelDesignAddInput: only internal callers (the import of a configuration preset) set it
export const addFintelDesign = async (context: AuthContext, user: AuthUser, fintelDesign: FintelDesignAddInput & { standard_id?: string }) => {
  await checkEnterpriseEdition(context);
  const fintelDesignWithDefault = { ...fintelDesign, default: fintelDesign.default ?? false };

  // The default status is stored on the object itself (fintelDesign) rather than on a parent entity.
  // While this simplifies certain aspects of the design, it makes it hard to guarantee that only one default exists at a time.
  // Without a lock, two concurrent operations (e.g. one setting a new default while another is promoting an existing design)
  // could leave us with multiple defaults or none at all.
  // Locking prevents this race condition.
  // Note: a cleaner long-term approach would be to store the default reference as a dedicated field on a settings entity,
  // which would make this unicity constraint trivial to enforce.
  const lock = fintelDesignWithDefault.default ? await lockResources(['fintel-design-default']) : null;
  try {
    const created = await createEntity(context, user, fintelDesignWithDefault, ENTITY_TYPE_FINTEL_DESIGN);
    if (fintelDesignWithDefault.default) {
      await applyUniqueDefaultFintelDesignConstraint(context, user, created.id);
    }
    await publishUserAction({
      user,
      event_type: 'mutation',
      event_scope: 'create',
      event_access: 'administration',
      message: `creates fintel design '${fintelDesign.name}'`,
      context_data: {
        id: created.id,
        entity_type: ENTITY_TYPE_FINTEL_DESIGN,
        input: fintelDesign,
      },
    });
    return notify(BUS_TOPICS[ENTITY_TYPE_FINTEL_DESIGN].ADDED_TOPIC, created, user);
  } finally {
    if (lock) await lock.unlock();
  }
};

// The designs marked as the default: one, except while a new default takes the place of the previous one. The id excluded is the new one
const findDefaultFintelDesigns = (context: AuthContext, user: AuthUser, { excludedId, baseData = false }: { excludedId?: string; baseData?: boolean } = {}) => {
  return fullEntitiesList<BasicStoreEntityFintelDesign>(context, user, [ENTITY_TYPE_FINTEL_DESIGN], {
    baseData,
    filters: {
      mode: FilterMode.And,
      filters: [
        { key: ['default'], values: [true] },
        ...(excludedId ? [{ key: ['id'], values: [excludedId], operator: FilterOperator.NotEq }] : []),
      ],
      filterGroups: [],
    },
  });
};

// The default design of the platform, undefined when it has none
export const findDefaultFintelDesign = async (context: AuthContext, user: AuthUser): Promise<BasicStoreEntityFintelDesign | undefined> => {
  const [defaultDesign] = await findDefaultFintelDesigns(context, user);
  return defaultDesign;
};

const applyUniqueDefaultFintelDesignConstraint = async (
  context: AuthContext,
  user: AuthUser,
  newDefaultDesignId: string,
): Promise<StoreEntityFintelDesign[]> => {
  const previousDefaultDesigns = await findDefaultFintelDesigns(context, user, { excludedId: newDefaultDesignId, baseData: true });

  if (previousDefaultDesigns.length === 0) {
    return [];
  }

  const results = await Promise.all(
    previousDefaultDesigns.map((entity) => updateAttribute<StoreEntityFintelDesign>(
      context,
      user,
      entity.id,
      ENTITY_TYPE_FINTEL_DESIGN,
      [{
        key: 'default',
        value: [false],
      }],
    )),
  );

  return results.map(({ element }) => element);
};

const uploadFintelDesignFile = async (context: AuthContext, user: AuthUser, fintelDesignId: string, file: FileUploadData) => {
  const fullFile = await file;
  const mimeType = guessMimeType(fullFile.filename);
  if (!mimeType.includes('image/')) {
    throw BadUserInputError('Fintel design logo file format must be image/', { mimeType });
  }
  // The size, the format and the completeness are checked on the bytes really read, before anything is stored
  const content = await readFintelDesignLogoUpload(fullFile.createReadStream());
  const fintelDesignLogoFile = { ...fullFile, filename: `${fintelDesignId}`, createReadStream: () => Readable.from([content]) };
  const { upload } = await uploadToStorage(context, user, FINTEL_DESIGN_LOGO_FOLDER, fintelDesignLogoFile, {});
  return { upload };
};

export const fintelDesignEditField = async (
  context: AuthContext,
  user: AuthUser,
  args: MutationFintelDesignFieldPatchArgs,
) => {
  await checkEnterpriseEdition(context);
  const { id, file, input } = args;
  const fintelDesign = await findById(context, user, id);
  if (!fintelDesign) {
    throw FunctionalError(`Fintel design ${id} cannot be found`);
  }
  let fileId;
  if (file) {
    const { upload } = await uploadFintelDesignFile(context, user, fintelDesign.internal_id, file);
    fileId = upload.id;
  }

  const finalInput = [...(input ?? []), ...(fileId ? [{ key: 'file_id', value: [fileId] }] : [])];
  if (finalInput.length === 0) {
    return null;
  }

  const settingDefault = finalInput.find((i) => i.key === 'default')?.value?.[0] === true;

  // The default status is stored on the object itself (fintelDesign) rather than on a parent entity.
  // While this simplifies certain aspects of the design, it makes it hard to guarantee that only one default exists at a time.
  // Without a lock, two concurrent operations (e.g. one setting a new default while another is promoting an existing design)
  // could leave us with multiple defaults or none at all.
  // Locking prevents this race condition.
  // Note: a cleaner long-term approach would be to store the default reference as a dedicated field on a settings entity,
  // which would make this unicity constraint trivial to enforce.
  const lock = settingDefault ? await lockResources(['fintel-design-default']) : null;
  try {
    const { element } = await updateAttribute<StoreEntityFintelDesign>(context, user, id, ENTITY_TYPE_FINTEL_DESIGN, finalInput);
    if (settingDefault) {
      await applyUniqueDefaultFintelDesignConstraint(context, user, element.id);
    }
    await publishUserAction({
      user,
      event_type: 'mutation',
      event_scope: 'update',
      event_access: 'administration',
      message: `updates ${(input ?? []).map((i) => i.key).join(', ')} for fintel design ${element.name}`,
      context_data: {
        id: element.id,
        entity_type: ENTITY_TYPE_FINTEL_DESIGN,
        input,
      },
    });
    return notify(BUS_TOPICS[ENTITY_TYPE_FINTEL_DESIGN].EDIT_TOPIC, element, user);
  } finally {
    if (lock) await lock.unlock();
  }
};

export const fintelDesignDelete = async (context: AuthContext, user: AuthUser, designId: string) => {
  await checkEnterpriseEdition(context);
  const deleted = await deleteElementById<StoreEntityFintelDesign>(
    context,
    user,
    designId,
    ENTITY_TYPE_FINTEL_DESIGN,
  );

  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'delete',
    event_access: 'administration',
    message: `deletes fintel design \`${deleted.name}\``,
    context_data: {
      id: deleted.id,
      entity_type: ENTITY_TYPE_FINTEL_DESIGN,
      input: deleted,
    },
  });

  return notify(BUS_TOPICS[ENTITY_TYPE_FINTEL_DESIGN].DELETE_TOPIC, deleted, user).then(() => designId);
};

export const fintelDesignEditContext = async (context: AuthContext, user: AuthUser, fintelDesignId: string, input?: EditContext) => {
  await checkEnterpriseEdition(context);
  if (input) {
    await setEditContext(user, fintelDesignId, input);
  }
  return storeLoadById(context, user, fintelDesignId, ABSTRACT_INTERNAL_OBJECT).then((fintelDesign) => {
    return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].CONTEXT_TOPIC, fintelDesign, user);
  });
};

import { v4 as uuidv4 } from 'uuid';
import Ajv from 'ajv';
import type { FileHandle } from 'fs/promises';
import { createEntity, deleteElementById, patchAttribute, updateAttribute } from '../../database/middleware';
import { fullEntitiesList, pageEntitiesConnection, storeLoadById } from '../../database/middleware-loader';
import type { BasicStoreEntityForm, FormSchemaDefinition, StoreEntityForm } from './form-types';
import { ENTITY_TYPE_FORM, FormFieldType, FormSchemaDefinitionSchema } from './form-types';
import type { AuthContext, AuthUser } from '../../types/user';
import { FunctionalError } from '../../config/errors';
import { connectorIdFromIngestId, registerConnectorForIngestion, unregisterConnectorForIngestion } from '../../domain/connector';
import { publishUserAction } from '../../listener/UserActionListener';
import { logApp } from '../../config/conf';
import { pushBundleToWorker } from '../../database/rabbitmq';
import { redisDeleteWorks } from '../../database/redis';
import { createWork, updateProcessedTime } from '../../domain/work';
import { ConnectorPriorityGroup, ConnectorType, type DraftWorkspaceAddInput, FilterMode, type FormSubmissionInput, type MemberAccessInput } from '../../generated/graphql';
import { now, nowTime } from '../../utils/format';
import { BYPASS, isUserHasCapability, SYSTEM_USER } from '../../utils/access';
import { bypassDraftContext, getDraftContext } from '../../utils/draftContext';
import { addDraftWorkspace, deleteDraftWorkspace } from '../draftWorkspace/draftWorkspace-domain';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../draftWorkspace/draftWorkspace-types';
import pjson from '../../../package.json';
import { extractContentFrom } from '../../utils/fileToContent';
import { addFormIntakeCreatedCount, addFormIntakeDeletedCount, addFormIntakeSubmittedCount, addFormIntakeUpdatedCount } from '../../manager/telemetryManager';
import { validateFormSubmission } from './form-validation';
import { normalizeOptionId } from './form-utils';
import {
  countPendingLabels,
  getPendingMainEntityAuthor,
  getPendingUploadCopies,
  readUploads,
  resolvePendingFieldRefs,
  validatePendingPayload,
  validatePendingRoots,
} from './form-pending';
import { canUpdateKnowledgeIn, checkFormSubmissionAccess } from './form-submission-context';
import { buildAdditionalEntities, buildMainStixEntities, buildRelationships, wrapInContainerOrPush } from './form-bundle-builder';

export { completeEntity } from './form-entity-builder';

const ajv = new Ajv();
const validateSchema = ajv.compile(FormSchemaDefinitionSchema);

// What is wrong with a form schema, undefined when it is valid: the same compiled schema as addForm and formEditField, whose error text is kept as it is
export const formSchemaErrors = (schema: unknown): string | undefined => {
  return validateSchema(schema) ? undefined : ajv.errorsText(validateSchema.errors);
};

export const addForm = async (
  context: AuthContext,
  user: AuthUser,
  input: any,
): Promise<BasicStoreEntityForm> => {
  let parsedSchema: FormSchemaDefinition;
  try {
    parsedSchema = JSON.parse(input.form_schema);
  } catch (error) {
    throw FunctionalError(`Invalid JSON in form_schema: ${error}`);
  }

  const isValid = validateSchema(parsedSchema);
  if (!isValid) {
    throw FunctionalError(`Invalid form schema: ${JSON.stringify(validateSchema.errors)}`);
  }

  const existingForms = await fullEntitiesList(context, user, ['Form'], {
    filters: {
      mode: FilterMode.And,
      filters: [
        { key: ['name'], values: [input.name] },
        { key: ['main_entity_type'], values: [parsedSchema.mainEntityType] },
      ],
      filterGroups: [],
    },
  });

  if (existingForms.length > 0) {
    throw FunctionalError(`A form with the name "${input.name}" already exists for entity type "${parsedSchema.mainEntityType}"`);
  }

  const formToCreate: Partial<BasicStoreEntityForm> = {
    name: input.name,
    description: input.description,
    main_entity_type: parsedSchema.mainEntityType,
    form_schema: input.form_schema,
    active: input.active ?? true,
  };

  const { element, isCreation } = await createEntity(
    context,
    user,
    formToCreate,
    ENTITY_TYPE_FORM,
    { complete: true },
  );

  if (isCreation) {
    await registerConnectorForIngestion(context, {
      id: element.id,
      type: 'FORM',
      name: element.name,
      is_running: element.active ?? false,
      connector_user_id: user.id,
      connector_priority_group: ConnectorPriorityGroup.Realtime,
    });

    await publishUserAction({
      user,
      event_type: 'mutation',
      event_scope: 'create',
      event_access: 'administration',
      message: `creates form intake \`${input.name}\``,
      context_data: { id: element.id, entity_type: ENTITY_TYPE_FORM, input: { name: input.name, mainEntityType: parsedSchema.mainEntityType } },
    });

    await addFormIntakeCreatedCount();
  }

  return element;
};

export const findById = async (
  context: AuthContext,
  user: AuthUser,
  formId: string,
): Promise<BasicStoreEntityForm> => {
  return storeLoadById<BasicStoreEntityForm>(context, user, formId, ENTITY_TYPE_FORM);
};

export const findFormPaginated = async (
  context: AuthContext,
  user: AuthUser,
  opts = {},
) => {
  return pageEntitiesConnection<BasicStoreEntityForm>(context, user, [ENTITY_TYPE_FORM], opts);
};

export const findAllForms = async (
  context: AuthContext,
  user: AuthUser,
  opts = {},
) => {
  return fullEntitiesList<BasicStoreEntityForm>(context, user, [ENTITY_TYPE_FORM], opts);
};

export const patchForm = async (
  context: AuthContext,
  user: AuthUser,
  id: string,
  patch: object,
) => {
  const patched = await patchAttribute(context, user, id, ENTITY_TYPE_FORM, patch);
  return patched.element;
};

export const formEditField = async (
  context: AuthContext,
  user: AuthUser,
  formId: string,
  input: { key: string; value: string | string[] | null }[],
): Promise<StoreEntityForm> => {
  const updates = input.map(({ key, value }) => {
    if (key === 'form_schema' && value) {
      try {
        const parsedSchema = JSON.parse(value as string);
        const isValid = validateSchema(parsedSchema);
        if (!isValid) {
          throw FunctionalError(`Invalid form schema: ${JSON.stringify(validateSchema.errors)}`);
        }
      } catch (error) {
        if (error instanceof FunctionalError) throw error;
        throw FunctionalError(`Invalid JSON in form_schema: ${error}`);
      }
    }
    return { key, value: Array.isArray(value) ? value : [value] };
  });

  const { element } = await updateAttribute<StoreEntityForm>(context, user, formId, ENTITY_TYPE_FORM, updates);

  const activeUpdate = input.find(({ key }) => key === 'active');
  if (activeUpdate) {
    const isActive = activeUpdate.value === 'true' || (Array.isArray(activeUpdate.value) && activeUpdate.value[0] === 'true');
    await registerConnectorForIngestion(context, {
      id: element.id,
      type: 'FORM',
      name: element.name,
      is_running: isActive,
      connector_user_id: user.id,
    });
  }

  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `updates form intake \`${element.name}\``,
    context_data: { id: formId, entity_type: ENTITY_TYPE_FORM, input: { name: element.name } },
  });

  await addFormIntakeUpdatedCount();

  return element;
};

export const formDelete = async (
  context: AuthContext,
  user: AuthUser,
  formId: string,
) => {
  const form = await findById(context, user, formId);

  await unregisterConnectorForIngestion(context, formId);
  await deleteElementById(context, user, formId, ENTITY_TYPE_FORM);

  if (form) {
    await publishUserAction({
      user,
      event_type: 'mutation',
      event_scope: 'delete',
      event_access: 'administration',
      message: `deletes form intake \`${form.name}\``,
      context_data: { id: formId, entity_type: ENTITY_TYPE_FORM, input: { name: form.name } },
    });

    await addFormIntakeDeletedCount();
  }

  return formId;
};

export interface FormParsed extends Omit<StoreEntityForm, 'form_schema'> {
  form_schema: FormSchemaDefinition;
}

export const resolveMainEntityAuthorFromValues = (
  schema: FormSchemaDefinition,
  values: Record<string, any>,
): string | null => {
  const createdByField = schema.fields.find((f) => f.type === FormFieldType.CreatedBy);
  const createdByKeys = Array.from(new Set([
    createdByField?.name,
    createdByField?.attributeMapping?.attributeName,
    'createdBy',
  ].filter((k): k is string => typeof k === 'string' && k.length > 0)));
  const resolveIn = (container: any): string | undefined => {
    for (let i = 0; i < createdByKeys.length; i += 1) {
      const id = normalizeOptionId(container?.[createdByKeys[i]]);
      if (id) return id;
    }
    return undefined;
  };
  return (
    resolveIn(values)
    || resolveIn(values.mainEntityFields)
    || resolveIn(Array.isArray(values.mainEntityGroups) ? values.mainEntityGroups[0] : undefined)
    || getPendingMainEntityAuthor(values)
    || null
  );
};

export const resolveDraftFieldDefaults = (
  formName: string,
  values: Record<string, unknown>,
  draftDefaults: FormSchemaDefinition['draftDefaults'] | undefined,
  isBypass: boolean = false,
) => {
  const explicitDraftName = typeof values.draftName === 'string' ? values.draftName.trim() : '';
  const draftNameDefaultValue = (draftDefaults?.name?.defaultValue ?? '').trim();
  const defaultDraftName = draftNameDefaultValue.length > 0 ? draftNameDefaultValue : '';
  const canOverrideDraftName = isBypass || (draftDefaults?.name?.isEditable !== false);
  const finalDraftName = (canOverrideDraftName ? explicitDraftName : '') || defaultDraftName || `${formName} - ${nowTime()}`;

  const hasExplicitDraftDescription = Object.hasOwn(values, 'draftDescription');
  const explicitDraftDescription = typeof values.draftDescription === 'string' ? values.draftDescription.trim() : '';
  const draftDescriptionDefaultValue = (draftDefaults?.description?.defaultValue ?? '').trim();
  const defaultDraftDescription = draftDescriptionDefaultValue.length > 0 ? draftDescriptionDefaultValue : '';
  const canOverrideDraftDescription = isBypass || (draftDefaults?.description?.isEditable !== false);
  const finalDraftDescription = (canOverrideDraftDescription && hasExplicitDraftDescription) ? explicitDraftDescription : defaultDraftDescription;

  const hasExplicitDraftAssignees = Object.hasOwn(values, 'draftObjectAssignee');
  const explicitDraftAssignees = Array.isArray(values.draftObjectAssignee)
    ? values.draftObjectAssignee.map(normalizeOptionId).filter((id): id is string => !!id)
    : [];
  const draftAssigneeDefaults = (draftDefaults?.objectAssignee?.defaults ?? [])
    .map(normalizeOptionId)
    .filter((id): id is string => !!id);
  const defaultDraftAssignees = draftAssigneeDefaults.length > 0 ? draftAssigneeDefaults : [];
  const canOverrideDraftAssignees = isBypass || (draftDefaults?.objectAssignee?.isEditable !== false);
  const finalDraftAssignees = (canOverrideDraftAssignees && hasExplicitDraftAssignees) ? explicitDraftAssignees : defaultDraftAssignees;

  const hasExplicitDraftParticipants = Object.hasOwn(values, 'draftObjectParticipant');
  const explicitDraftParticipants = Array.isArray(values.draftObjectParticipant)
    ? values.draftObjectParticipant.map(normalizeOptionId).filter((id): id is string => !!id)
    : [];
  const draftParticipantDefaults = (draftDefaults?.objectParticipant?.defaults ?? [])
    .map(normalizeOptionId)
    .filter((id): id is string => !!id);
  const defaultDraftParticipants = draftParticipantDefaults.length > 0 ? draftParticipantDefaults : [];
  const canOverrideDraftParticipants = isBypass || (draftDefaults?.objectParticipant?.isEditable !== false);
  const finalDraftParticipants = (canOverrideDraftParticipants && hasExplicitDraftParticipants) ? explicitDraftParticipants : defaultDraftParticipants;

  return {
    finalDraftName,
    finalDraftDescription,
    finalDraftAssignees,
    finalDraftParticipants,
  };
};

const normalizeGroupsRestrictionIds = (groupsRestriction: unknown): string[] | undefined => {
  if (!Array.isArray(groupsRestriction)) {
    return undefined;
  }
  const ids = groupsRestriction
    .map((group) => normalizeOptionId(group))
    .filter((groupId): groupId is string => !!groupId);
  return ids.length > 0 ? ids : undefined;
};

type NormalizedDraftAuthorizedMemberRule = {
  value: string;
  accessRight: string;
  groupsRestrictionIds?: string[];
};

const normalizeDraftAuthorizedMemberRule = (rule: unknown): NormalizedDraftAuthorizedMemberRule | null => {
  if (rule === null || rule === undefined) {
    return null;
  }

  if (typeof rule === 'object') {
    const legacyRule = rule as { type?: string; intersectionGroup?: string };
    if (legacyRule.type === 'CREATOR') {
      return { value: 'CREATORS', accessRight: 'admin' };
    }
    if (legacyRule.type === 'AUTHOR_ORG') {
      return {
        value: 'AUTHOR',
        accessRight: 'admin',
        groupsRestrictionIds: legacyRule.intersectionGroup ? [legacyRule.intersectionGroup] : undefined,
      };
    }
  }

  const value = normalizeOptionId(rule);
  if (!value) {
    return null;
  }

  const accessRight = (typeof rule === 'object' && (rule as { accessRight?: string }).accessRight)
    ? (rule as { accessRight: string }).accessRight
    : 'admin';

  return {
    value,
    accessRight,
    groupsRestrictionIds: typeof rule === 'object'
      ? normalizeGroupsRestrictionIds((rule as { groupsRestriction?: unknown }).groupsRestriction)
      : undefined,
  };
};

const makeCompositeKey = (id: string, groupsRestrictionIds: string[] | undefined): string => {
  if (!groupsRestrictionIds || groupsRestrictionIds.length === 0) return id;
  return `${id}::${[...groupsRestrictionIds].sort().join(',')}`;
};

export const resolveAuthorizedMembersForDraft = (
  user: AuthUser,
  rawRules: unknown[],
  createdBy: string | null = null,
): MemberAccessInput[] => {
  const authorizedMembersMap = new Map<string, MemberAccessInput>();
  rawRules.forEach((rule) => {
    const normalizedRule = normalizeDraftAuthorizedMemberRule(rule);
    if (!normalizedRule) {
      return;
    }

    const { value, accessRight, groupsRestrictionIds } = normalizedRule;
    if (value === 'CREATORS') {
      const existing = authorizedMembersMap.get(user.id)
        || { id: user.id, access_right: accessRight };

      authorizedMembersMap.set(user.id, {
        ...existing,
        access_right: existing.access_right || accessRight,
        // CREATORS is always unrestricted in form intake.
        groups_restriction_ids: undefined,
      });
      return;
    }

    if (value === 'AUTHOR') {
      if (createdBy) {
        // AUTHOR resolves to the STIX author of the draft (the createdBy entity, typically an Organization).
        const key = makeCompositeKey(createdBy, groupsRestrictionIds);
        if (!authorizedMembersMap.has(key)) {
          authorizedMembersMap.set(key, {
            id: createdBy,
            access_right: accessRight,
            groups_restriction_ids: groupsRestrictionIds,
          });
        }
      }
      return;
    }

    // Same composite-key logic for direct org/user/group rules.
    const key = makeCompositeKey(value, groupsRestrictionIds);
    if (!authorizedMembersMap.has(key)) {
      authorizedMembersMap.set(key, {
        id: value,
        access_right: accessRight,
        groups_restriction_ids: groupsRestrictionIds,
      });
    }
  });

  return Array.from(authorizedMembersMap.values());
};

export interface DraftPlan {
  draftInput: DraftWorkspaceAddInput & { bypassMandatoryAttributes?: boolean };
}

export const buildDraftPlan = (
  formName: string,
  schema: FormSchemaDefinition,
  values: Record<string, any>,
  user: AuthUser,
  isBypass: boolean = false,
): DraftPlan => {
  let createdBy: string | null = null;
  const {
    finalDraftName,
    finalDraftDescription,
    finalDraftAssignees,
    finalDraftParticipants,
  } = resolveDraftFieldDefaults(formName, values, schema.draftDefaults, isBypass);

  // Apply draft defaults for author
  const canOverrideDraftAuthor = isBypass || (schema.draftDefaults?.author?.isEditable !== false);
  const isAuthorRequired = schema.draftDefaults?.author?.isRequired === true;
  const hasExplicitDraftAuthor = Object.hasOwn(values, 'draftAuthor');
  if (canOverrideDraftAuthor && values.draftAuthor) {
    createdBy = normalizeOptionId(values.draftAuthor) || null;
  } else if (canOverrideDraftAuthor && hasExplicitDraftAuthor && !isAuthorRequired && schema.draftDefaults?.author?.type !== 'main_entity_author') {
    // User explicitly cleared the field; it's editable and not required → honour the opt-out
    // Exception: main_entity_author type — empty means "inherit from main entity", not opt-out
    createdBy = null;
  } else if (schema.draftDefaults?.author) {
    if (schema.draftDefaults.author.type === 'static') {
      createdBy = schema.draftDefaults.author.defaultValue || null;
    } else if (schema.draftDefaults.author.type === 'main_entity_author') {
      createdBy = resolveMainEntityAuthorFromValues(schema, values);
    } else if (schema.draftDefaults.author.type === 'none') {
      createdBy = null;
    }
  }

  // Apply explicit authorized members from form submission
  // Bypass users can always override; non-bypass users can override when the field is editable
  const canOverrideAuthorizedMembers = isBypass || schema.draftDefaults?.authorizedMembers?.isEditable;
  // AUTHOR-type authorized-member rules ("author's org") must resolve even when the
  // "Draft Author" section itself is left unconfigured, so fall back to the main
  // entity's author in that case only - not when the admin set type 'none' or the
  // submitter explicitly opted out, which must keep excluding that org.
  const authorForAuthorizedMembers = createdBy
    ?? (!schema.draftDefaults?.author ? resolveMainEntityAuthorFromValues(schema, values) : null);
  let authorized_members: MemberAccessInput[] = [];
  if (canOverrideAuthorizedMembers && Array.isArray(values.draftAuthorizedMembers)) {
    authorized_members = resolveAuthorizedMembersForDraft(user, values.draftAuthorizedMembers, authorForAuthorizedMembers);
  } else if (schema.draftDefaults?.authorizedMembers?.enabled && schema.draftDefaults.authorizedMembers.defaults) {
    authorized_members = resolveAuthorizedMembersForDraft(user, schema.draftDefaults.authorizedMembers.defaults, authorForAuthorizedMembers);
  }

  const draftInput: DraftWorkspaceAddInput & { bypassMandatoryAttributes?: boolean } = {
    name: finalDraftName,
  };
  if (finalDraftDescription.length > 0) draftInput.description = finalDraftDescription;
  if (finalDraftAssignees.length > 0) draftInput.objectAssignee = finalDraftAssignees;
  if (finalDraftParticipants.length > 0) draftInput.objectParticipant = finalDraftParticipants;
  if (createdBy) draftInput.createdBy = createdBy;
  if (authorized_members.length > 0) draftInput.authorized_members = authorized_members;
  // Form intake configuration must override customization mandatory attributes.
  draftInput.bypassMandatoryAttributes = true;

  return { draftInput };
};

export type SubmissionPlan =
  | { bundle: any; mainEntityStixId: string | undefined; finalIsDraft: true; draftPlan: DraftPlan }
  | { bundle: any; mainEntityStixId: string | undefined; finalIsDraft: false; draftPlan: null };

// planSubmission is the decision step: it resolves the submitted form values into the concrete
// STIX bundle and (when applicable) draft-workspace input that commitSubmission will persist.
// It performs no observable writes (no work item, no queue push, no draft workspace, no patch,
// no telemetry) — that boundary is what makes it safe to call speculatively/repeatedly without
// side effects on the platform. It is NOT a pure, input-only function though: entity/relationship
// materialization still needs read access to existing platform data (loadFormEntity/storeLoadById
// lookups, the pattern-conversion bridge) and generates a fresh bundle id, so replaying it with
// the same input is not guaranteed to be deterministic or replayable offline.
export const planSubmission = async (
  context: AuthContext,
  user: AuthUser,
  form: BasicStoreEntityForm,
  input: FormSubmissionInput,
  isDraft: boolean,
): Promise<SubmissionPlan> => {
  // eslint-disable-next-line no-useless-assignment
  let values = {} as Record<string, any>;
  try {
    values = JSON.parse(input.values);
  } catch (error) {
    throw FunctionalError('Cannot read values', { error });
  }

  const schema: FormSchemaDefinition = JSON.parse(form.form_schema);

  let finalIsDraft = isDraft;
  if (schema.isDraftByDefault === true) {
    if (schema.allowDraftOverride === false) {
      finalIsDraft = true;
    }
  }
  // A draft cannot be created inside a draft (indexing a Draft Workspace in a draft context is refused),
  // so a submission made from a draft is imported in that draft instead of in a new one.
  if (getDraftContext(context, user)) {
    finalIsDraft = false;
  }

  const isBypass = isUserHasCapability(user, BYPASS);
  validateFormSubmission(schema, values, isBypass);
  validatePendingPayload(values, input.files?.length ?? 0, schema);
  // A submission that creates no draft is imported in the current draft of the applicant, if any (see commitSubmission)
  const toDraft = finalIsDraft || !!getDraftContext(context, user); // '' once the applicant left a draft
  if (!isBypass) {
    checkFormSubmissionAccess(user, toDraft, { pendingLabels: countPendingLabels(values) });
  }
  validatePendingRoots(schema, values);
  const uploads = await readUploads(input.files, getPendingUploadCopies(values, schema));
  values = resolvePendingFieldRefs(values, schema, uploads);
  const bundle: any = {
    type: 'bundle',
    id: `bundle--${uuidv4()}`,
    spec_version: '2.1',
    objects: [],
  };

  const { mainEntityType } = schema;
  const { mainStixEntities, mainEntityStixId, isExistingMain } = await buildMainStixEntities(context, user, schema, values, mainEntityType, isBypass, uploads);
  const { additionalEntitiesMap, existingToAttach } = await buildAdditionalEntities(context, user, schema, values, bundle, {
    canUpdateKnowledge: canUpdateKnowledgeIn(user, toDraft),
    isBypass,
    uploads,
  });
  await buildRelationships(context, user, schema, values, mainStixEntities, additionalEntitiesMap, bundle);
  wrapInContainerOrPush(mainEntityType, mainStixEntities, bundle, schema.includeInContainer, { additionalEntitiesMap, isExistingMain, existingToAttach });

  let draftPlan: DraftPlan | null = null;
  if (finalIsDraft) {
    try {
      draftPlan = buildDraftPlan(form.name, schema, values, user, isBypass);
    } catch (error) {
      // Preserve the same error surface as commitSubmission's queue-push failures below,
      // since draft-plan building was part of that single try/catch before the split.
      logApp.error('[FORM] Error sending bundle to connector queue', { error });
      throw FunctionalError('Failed to process form submission', { cause: error });
    }
  }

  if (finalIsDraft) {
    if (!draftPlan) {
      throw FunctionalError('Failed to process form submission', { cause: new Error('Missing draft plan for a draft submission') });
    }
    return { bundle, mainEntityStixId, finalIsDraft: true, draftPlan };
  }
  return { bundle, mainEntityStixId, finalIsDraft: false, draftPlan: null };
};

export interface SubmissionResult {
  success: boolean;
  bundleId: string;
  message: string;
  entityId: string | undefined;
}

// Best effort: the submission failed, nothing must be imported for it. The push may still have reached the queue
// (a broker error after it accepted the message): the live state of the work is deleted first, so the worker skips such
// a bundle (WORK_NOT_ALIVE) and its binding to the applicant and the draft can no longer be used. Then the work is closed
// in error (as a connector does when it fails) and the draft created for this submission is deleted.
const rollbackFailedSubmission = async (context: AuthContext, draftId: string | null, workId: string | undefined) => {
  if (workId) {
    try {
      await redisDeleteWorks([workId]);
    } catch (cleanupError) {
      logApp.error('[FORM] Cannot end the work of a failed submission', { workId, cause: cleanupError });
    }
    try {
      await updateProcessedTime(context, SYSTEM_USER, workId, 'Form submission failed before the bundle was sent to the worker', true);
    } catch (cleanupError) {
      logApp.error('[FORM] Cannot close the work of a failed submission', { workId, cause: cleanupError });
    }
  }
  if (draftId) {
    try {
      await deleteDraftWorkspace(bypassDraftContext(context), SYSTEM_USER, draftId);
    } catch (cleanupError) {
      logApp.error('[FORM] Cannot delete the draft of a failed submission', { draftId, cause: cleanupError });
    }
  }
};

export const commitSubmission = async (
  context: AuthContext,
  user: AuthUser,
  formId: string,
  plan: SubmissionPlan,
): Promise<SubmissionResult> => {
  const { bundle, mainEntityStixId, finalIsDraft, draftPlan } = plan;
  try {
    logApp.info('[FORM] STIX Bundle generated', { bundleId: bundle.id, objectCount: bundle.objects.length });
    const connectorId = connectorIdFromIngestId(formId);
    const connector = { internal_id: connectorId, connector_type: ConnectorType.ExternalImport };
    const workName = `Form submission @ ${now()}`;
    const stixBundle = JSON.stringify(bundle);
    const content = Buffer.from(stixBundle, 'utf-8').toString('base64');

    // The draft and the work are created before the bundle is sent: if one step fails, the ones already done must not stay behind
    let createdDraftId: string | null = null;
    let workId: string | undefined;
    try {
      if (finalIsDraft && draftPlan) {
        const draft = await addDraftWorkspace(context, SYSTEM_USER, draftPlan.draftInput);
        createdDraftId = draft.id;
        // Patch creator_id to the actual submitter since the draft was created with SYSTEM_USER
        await patchAttribute(context, SYSTEM_USER, draft.id, ENTITY_TYPE_DRAFT_WORKSPACE, { creator_id: [user.id] });
      }
      // Nothing to import (only existing entities were picked): an empty bundle would leave its work in progress forever
      if (bundle.objects.length > 0) {
        // A submission that creates no draft is imported where it was made: in the current draft of the applicant, or in main
        const draftId = createdDraftId ?? (getDraftContext(context, user) || null);
        // The work is bound to the applicant, the form and the draft: the import is only allowed to write for this submission
        const formSubmission = { applicant_id: user.id, form_id: formId, draft_id: draftId };
        const work: any = await createWork(context, SYSTEM_USER, connector, workName, connector.internal_id, { receivedTime: now(), formSubmission });
        workId = work.id;
        await pushBundleToWorker(context, SYSTEM_USER, connectorId, {
          type: 'bundle',
          applicant_id: user.id,
          content,
          work_id: work.id,
          // An empty id (not null) makes the worker send an empty draft header: a missing header would make the API fall back
          // to the draft the applicant is in at import time, which may no longer be the one of the submission
          draft_id: draftId ?? '',
          // Without Create / Update knowledge, an existing object is not force merged (and not upserted, see isCreateOnlyFormImport)
          update: canUpdateKnowledgeIn(user, draftId !== null),
          no_split: true,
        });
      }
    } catch (error) {
      await rollbackFailedSubmission(context, createdDraftId, workId);
      throw error;
    }

    if (workId) {
      logApp.info('[FORM] Bundle sent to connector queue', { formId, workId, bundleId: bundle.id });
    } else {
      logApp.info('[FORM] Nothing to import, the submission only references existing entities', { formId, bundleId: bundle.id });
    }
    await addFormIntakeSubmittedCount();

    return {
      success: true,
      bundleId: bundle.id,
      message: workId ? 'Form submitted successfully and sent for processing' : 'Form submitted successfully, nothing to import',
      entityId: finalIsDraft ? createdDraftId ?? undefined : mainEntityStixId,
    };
  } catch (error) {
    logApp.error('[FORM] Error sending bundle to connector queue', { error });
    throw FunctionalError('Failed to process form submission', { cause: error });
  }
};

// Submit a form and convert to STIX bundle
export const formSubmit = async (
  context: AuthContext,
  user: AuthUser,
  input: FormSubmissionInput,
  isDraft: boolean = false,
): Promise<SubmissionResult> => {
  const form = await findById(context, user, input.formId);
  if (!form) {
    throw FunctionalError('Form not found', { id: input.formId });
  }
  if (form.active === false) {
    throw FunctionalError('Form is inactive', { id: input.formId });
  }

  const plan = await planSubmission(context, user, form, input, isDraft);
  return commitSubmission(context, user, form.id, plan);
};

export const generateFormExportConfiguration = async (
  form: BasicStoreEntityForm,
) => {
  const exportConfiguration = {
    openCTI_version: pjson.version,
    type: 'form',
    configuration: {
      name: form.name,
      description: form.description,
      form_schema: form.form_schema,
      active: form.active,
    },
  };
  return JSON.stringify(exportConfiguration);
};

export const importFormConfiguration = async (
  context: AuthContext,
  user: AuthUser,
  file: Promise<FileHandle>,
) => {
  const parsedData = await extractContentFrom(file);
  if (parsedData.type !== 'form') {
    throw FunctionalError('Invalid import file type', { expected: 'form', received: parsedData.type });
  }
  const { configuration } = parsedData;
  const formToCreate = {
    name: configuration.name,
    description: configuration.description || '',
    form_schema: configuration.form_schema,
    active: configuration.active !== undefined ? configuration.active : true,
  };
  const createdForm = await addForm(context, user, formToCreate);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'create',
    event_access: 'administration',
    message: `imports form \`${createdForm.name}\``,
    context_data: { id: createdForm.id, entity_type: ENTITY_TYPE_FORM, input: formToCreate },
  });
  return createdForm;
};

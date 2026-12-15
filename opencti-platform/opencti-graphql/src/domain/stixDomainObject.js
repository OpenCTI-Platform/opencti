import * as R from 'ramda';
import { BUS_TOPICS } from '../config/conf';
import { delEditContext, notify, setEditContext } from '../database/redis';
import {
  createEntity,
  deleteElementById,
  distributionEntities,
  storeLoadByIdWithRefs,
  timeSeriesEntities,
  updateAttribute,
  updateAttributeFromLoadedWithRefs,
  validateCreatedBy,
} from '../database/middleware';
import {
  fullEntitiesThroughRelationsToList,
  pageEntitiesConnection,
  pageRegardingEntitiesConnection,
  topRelationsList,
  storeLoadById,
  storeLoadByIds,
  fullEntitiesList,
} from '../database/middleware-loader';
import { elCount, elFindByIds } from '../database/engine';
import { workToExportFile } from './work';
import { BadUserInputError, ForbiddenAccess, FunctionalError, ValidationError } from '../config/errors';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../modules/organization/organization-types';
import { restrictTypes } from '../schema/stixCoreObject';
import { isEmptyField, isNotEmptyField, READ_INDEX_INFERRED_ENTITIES, READ_INDEX_STIX_DOMAIN_OBJECTS, UPDATE_OPERATION_REMOVE } from '../database/utils';
import {
  ENTITY_TYPE_CONTAINER_NOTE,
  ENTITY_TYPE_CONTAINER_REPORT,
  ENTITY_TYPE_IDENTITY_SECTOR,
  isStixDomainObject,
  isStixDomainObjectIdentity,
  isStixDomainObjectLocation,
  isStixDomainObjectThreatActor,
} from '../schema/stixDomainObject';
import { ABSTRACT_STIX_CYBER_OBSERVABLE, ABSTRACT_STIX_DOMAIN_OBJECT, buildRefRelationKey, INPUT_CREATED_BY, INPUT_MARKINGS, INPUT_OBJECTS } from '../schema/general';
import { RELATION_CREATED_BY, RELATION_OBJECT_ASSIGNEE } from '../schema/stixRefRelationship';
import { askEntityExport, askListExport, exportTransformFilters } from './stix';
import { RELATION_IN_PIR } from '../schema/internalRelationship';
import { RELATION_BASED_ON } from '../schema/stixCoreRelationship';
import { checkScore, now, utcDate } from '../utils/format';
import { ENTITY_TYPE_USER } from '../schema/internalObject';
import { schemaRelationsRefDefinition } from '../schema/schema-relationsRef';
import { stixDomainObjectOptions } from '../schema/stixDomainObjectOptions';
import { stixObjectOrRelationshipAddRefRelation, stixObjectOrRelationshipDeleteRefRelation } from './stixObjectOrStixRelationship';
import { entityLocationType, identityClass, xOpenctiType } from '../schema/attribute-definition';
import { addFilter } from '../utils/filtering/filtering-utils';
import { ENTITY_TYPE_INDICATOR } from '../modules/indicator/indicator-types';
import { isUserHasCapability, SETTINGS_SET_ACCESSES, validateMarking } from '../utils/access';
import { editAuthorizedMembers } from '../utils/authorizedMembers';
import { getPirWithAccessCheck } from '../modules/pir/pir-checkPirAccess';
import { isEnterpriseEdition } from '../enterprise-edition/ee';
import { paginatedForExportContext, paginatedForPathWithEnrichment } from '../modules/internal/document/document-domain';
import { ENTITY_TYPE_FINTEL_TEMPLATE } from '../modules/fintelTemplate/fintelTemplate-types';

import { ENTITY_TYPE_CONTAINER_GROUPING } from '../modules/grouping/grouping-types';
import { COVERED_ENTITIES_TYPE } from '../modules/securityCoverage/securityCoverage-domain';
import { removeHasCoveredForRemovedEntities } from '../modules/securityCoverage/securityCoverage-utils';
import { HAS_COVERED_TARGETS_TYPE } from '../modules/securityCoverage/securityCoverageResult/securityCoverageResult-utils';

export const findStixDomainObjectPaginated = async (context, user, args) => {
  let types = [];
  if (isNotEmptyField(args.types)) {
    types = R.filter((type) => isStixDomainObject(type), args.types);
  }
  if (types.length === 0) {
    types.push(ABSTRACT_STIX_DOMAIN_OBJECT);
  }
  return pageEntitiesConnection(context, user, types, args);
};

export const findById = async (context, user, stixDomainObjectId) => storeLoadById(context, user, stixDomainObjectId, ABSTRACT_STIX_DOMAIN_OBJECT);

export const batchStixDomainObjects = async (context, user, objectsIds) => {
  const objectsToFinds = R.uniq(objectsIds.filter((u) => isNotEmptyField(u)));
  const objects = await elFindByIds(context, user, objectsToFinds, { toMap: true });
  return objectsIds.map((id) => objects[id]);
};

export const assigneesPaginated = async (context, user, stixDomainObjectId, args) => {
  return pageRegardingEntitiesConnection(context, user, stixDomainObjectId, RELATION_OBJECT_ASSIGNEE, ENTITY_TYPE_USER, false, args);
};

// region time series
export const stixDomainObjectsTimeSeries = (context, user, args) => {
  let types = [];
  if (isNotEmptyField(args.types)) {
    types = R.filter((type) => isStixDomainObject(type), args.types);
  }
  if (types.length === 0) {
    types.push(ABSTRACT_STIX_DOMAIN_OBJECT);
  }
  return timeSeriesEntities(context, user, types, args);
};

export const stixDomainObjectsTimeSeriesByAuthor = (context, user, args) => {
  const { authorId } = args;
  const types = restrictTypes(args.types, isStixDomainObject, ABSTRACT_STIX_DOMAIN_OBJECT);
  const filters = addFilter(args.filters, buildRefRelationKey(RELATION_CREATED_BY, '*'), authorId);
  return timeSeriesEntities(context, user, types, { ...args, filters });
};

export const stixDomainObjectsNumber = (context, user, args) => ({
  count: elCount(context, user, args.onlyInferred ? READ_INDEX_INFERRED_ENTITIES : READ_INDEX_STIX_DOMAIN_OBJECTS, args),
  total: elCount(context, user, args.onlyInferred ? READ_INDEX_INFERRED_ENTITIES : READ_INDEX_STIX_DOMAIN_OBJECTS, R.dissoc('endDate', args)),
});

export const stixDomainObjectsDistributionByEntity = async (context, user, args) => {
  const { relationship_type, objectId } = args;
  const types = restrictTypes(args.types, isStixDomainObject, ABSTRACT_STIX_DOMAIN_OBJECT);
  const filters = addFilter(args.filters, relationship_type.map((n) => buildRefRelationKey(n, '*')), objectId);
  return distributionEntities(context, user, types, { ...args, filters });
};

export const stixDomainObjectAvatar = (stixDomainObject) => {
  const files = stixDomainObject.x_opencti_files ?? [];
  return files.sort((a, b) => (a.order || 0) - (b.order || 0)).find((n) => n.mime_type.includes('image/') && !!n.inCarousel);
};
// endregion

// region PIR
export const stixDomainObjectPirInformation = async (context, user, stixDomainObject, pirId) => {
  // check pir access
  await getPirWithAccessCheck(context, user, pirId);
  // fetch stix domain object pir information
  const pirInformation = (stixDomainObject.pir_information ?? []).find((s) => s.pir_id === pirId);
  // retrieve asociated in-pir relationship
  const inPirRelations = await topRelationsList(context, user, RELATION_IN_PIR, {
    filters: {
      mode: 'and',
      filters: [
        { key: 'fromId', values: [stixDomainObject.id] },
        { key: 'toId', values: [pirId] },
      ],
      filterGroups: [],
    },
  });
  // return pir useful information
  return {
    pir_score: pirInformation?.pir_score,
    last_pir_score_date: pirInformation?.last_pir_score_date,
    pir_explanation: inPirRelations.length !== 1 ? [] : inPirRelations[0].pir_explanation,
  };
};

export const getFilesFromTemplate = async (context, user, stixDomainObject, args) => {
  const isEE = await isEnterpriseEdition(context);
  if (!isEE) {
    return null;
  }
  const { first, prefixMimeType } = args;
  const opts = { first, prefixMimeTypes: prefixMimeType ? [prefixMimeType] : null, entity_id: stixDomainObject.id, entity_type: stixDomainObject.entity_type };
  return paginatedForPathWithEnrichment(context, user, `fromTemplate/${stixDomainObject.entity_type}/${stixDomainObject.id}`, stixDomainObject.id, opts);
};

export const getFintelTemplates = async (context, user, stixDomainObject) => {
  const isEE = await isEnterpriseEdition(context);
  if (!isEE) {
    return null;
  }
  const nowDate = new Date().getTime();
  const filters = {
    mode: 'and',
    filters: [
      {
        key: 'settings_types',
        values: [stixDomainObject.entity_type],
        operator: 'eq',
      },
      {
        key: 'start_date',
        values: [nowDate],
        operator: 'lte',
      },
    ],
    filterGroups: [],
  };
  return fullEntitiesList(context, user, [ENTITY_TYPE_FINTEL_TEMPLATE], { filters });
};

// region export
export const stixDomainObjectsExportFiles = async (context, user, exportContext, { first }) => {
  return paginatedForExportContext(context, user, exportContext, { first });
};

export const stixDomainObjectsExportAsk = async (context, user, args) => {
  const { exportContext, format, exportType, contentMaxMarkings, selectedIds, fileMarkings } = args;
  const { search, orderBy, orderMode, filters } = args;
  const filteringArgs = { search, orderBy, orderMode, filters };
  const ordersOpts = stixDomainObjectOptions.StixDomainObjectsOrdering;
  const listParams = await exportTransformFilters(context, user, filteringArgs, ordersOpts, user.id);
  const works = await askListExport(context, user, exportContext, format, selectedIds, listParams, exportType, contentMaxMarkings, fileMarkings);
  return works.map((w) => workToExportFile(w));
};
export const stixDomainObjectExportAsk = async (context, user, stixDomainObjectId, input) => {
  const { format, exportType, contentMaxMarkings, fileMarkings } = input;
  const entity = await storeLoadById(context, user, stixDomainObjectId, ABSTRACT_STIX_DOMAIN_OBJECT);
  const works = await askEntityExport(context, user, format, entity, exportType, contentMaxMarkings, fileMarkings);
  return works.map((w) => workToExportFile(w));
};

// endregion

export const handleInnerType = (data, innerType) => {
  if (isStixDomainObjectIdentity(innerType)) {
    return {
      ...data,
      [identityClass.name]: innerType === ENTITY_TYPE_IDENTITY_SECTOR ? 'class' : innerType.toLowerCase(),
    };
  }
  if (isStixDomainObjectLocation(innerType)) {
    return {
      ...data,
      [entityLocationType.name]: innerType,
    };
  }
  if (isStixDomainObjectThreatActor(innerType)) {
    return {
      ...data,
      [xOpenctiType.name]: innerType,
    };
  }
  return data;
};

// region mutation
export const addStixDomainObject = async (context, user, stixDomainObject) => {
  const innerType = stixDomainObject.type;
  if (!isStixDomainObject(innerType)) {
    throw BadUserInputError('This method can only create Stix domain');
  }
  let data = stixDomainObject;
  data = handleInnerType(data, innerType);

  if (innerType === ENTITY_TYPE_CONTAINER_REPORT) {
    data.published = utcDate();
  }
  if (innerType === ENTITY_TYPE_CONTAINER_GROUPING) {
    if (isEmptyField(stixDomainObject.context)) {
      throw ValidationError('You need to specify a context to create an grouping', 'context');
    }
  }
  if (innerType === ENTITY_TYPE_INDICATOR) {
    if (isEmptyField(stixDomainObject.pattern) || isEmptyField(stixDomainObject.pattern_type)) {
      throw ValidationError('You need to specify a pattern/pattern_type to create an indicator', isEmptyField(stixDomainObject.pattern) ? 'pattern' : 'pattern_type');
    }
  }
  if (innerType === ENTITY_TYPE_CONTAINER_NOTE) {
    data.created = data.created || now();
  }
  // Create the element
  const created = await createEntity(context, user, R.dissoc('type', data), innerType);
  return notify(BUS_TOPICS[ABSTRACT_STIX_DOMAIN_OBJECT].ADDED_TOPIC, created, user);
};

/**
 * @param {*} context
 * @param {*} user
 * @param {string} stixDomainObjectId
 * @param {string | string[]} stixDomainObjectType - Required entity type(s) for validation
 */
export const stixDomainObjectDelete = async (context, user, stixDomainObjectId, stixDomainObjectType) => {
  const stixDomainObject = await storeLoadById(
    context,
    user,
    stixDomainObjectId,
    stixDomainObjectType,
    { includeDeletedInDraft: true },
  );

  if (!stixDomainObject) {
    throw FunctionalError('Cannot delete the object, Stix-Domain-Object cannot be found.', { id: stixDomainObjectId, types: stixDomainObjectType });
  }

  await deleteElementById(context, user, stixDomainObjectId, stixDomainObject.entity_type);
  await notify(BUS_TOPICS[ABSTRACT_STIX_DOMAIN_OBJECT].DELETE_TOPIC, stixDomainObject, user);
  return stixDomainObjectId;
};

/**
 * To use only for abstract deletion, if type is know please use stixDomainObjectDelete.
 */
const stixDomainObjectDeleteUnchecked = async (context, user, stixDomainObjectId) => {
  const stixDomainObject = await storeLoadById(context, user, stixDomainObjectId, ABSTRACT_STIX_DOMAIN_OBJECT, { includeDeletedInDraft: true });
  if (!stixDomainObject) {
    throw FunctionalError('Cannot delete the object, Stix-Domain-Object cannot be found.', { id: stixDomainObjectId });
  }
  await deleteElementById(context, user, stixDomainObjectId, stixDomainObject.entity_type);
  await notify(BUS_TOPICS[ABSTRACT_STIX_DOMAIN_OBJECT].DELETE_TOPIC, stixDomainObject, user);
  return stixDomainObjectId;
};

export const stixDomainObjectsDelete = async (context, user, stixDomainObjectsIds) => {
  for (let i = 0; i < stixDomainObjectsIds.length; i += 1) {
    await stixDomainObjectDeleteUnchecked(context, user, stixDomainObjectsIds[i]);
  }
  return stixDomainObjectsIds;
};

// region relation ref
export const stixDomainObjectAddRelation = async (context, user, stixDomainObjectId, input, opts = {}) => {
  return stixObjectOrRelationshipAddRefRelation(context, user, stixDomainObjectId, input, ABSTRACT_STIX_DOMAIN_OBJECT, opts);
};
export const stixDomainObjectDeleteRelation = async (context, user, stixDomainObjectId, toId, relationshipType, opts = {}) => {
  return stixObjectOrRelationshipDeleteRefRelation(context, user, stixDomainObjectId, toId, relationshipType, ABSTRACT_STIX_DOMAIN_OBJECT, opts);
};
// endregion

const verifyGrantableGroupInput = (user, input) => {
  const grantableGroupsInput = input.find((e) => e.key === 'grantable_groups');
  if (!grantableGroupsInput) {
    return;
  }
  if (!isUserHasCapability(user, SETTINGS_SET_ACCESSES)) {
    throw ForbiddenAccess();
  }
};

// The dashboard the members of an organization open on, and its preset, change the home page of everyone in it:
// reserved to the administrators of the accesses, like the other access settings. Checked here so that every edition
// path of an organization (organizationFieldPatch, stixDomainObjectEdit) goes through it.
const ORGANIZATION_ACCESS_SETTINGS_KEYS = ['default_dashboard', 'default_dashboard_preset'];
const verifyOrganizationAccessSettingsInput = (user, stixDomainObject, input) => {
  if (stixDomainObject.entity_type !== ENTITY_TYPE_IDENTITY_ORGANIZATION) {
    return;
  }
  const touchesAccessSettings = input.some(({ key }) => ORGANIZATION_ACCESS_SETTINGS_KEYS.includes(key));
  if (touchesAccessSettings && !isUserHasCapability(user, SETTINGS_SET_ACCESSES)) {
    throw ForbiddenAccess('The default dashboard of an organization is reserved to the administrators');
  }
};

export const stixDomainObjectEditField = async (context, user, stixObjectId, input, opts = {}) => {
  const stixDomainObject = await storeLoadById(context, user, stixObjectId, ABSTRACT_STIX_DOMAIN_OBJECT);
  if (!stixDomainObject) {
    throw FunctionalError('Cannot edit the field, Stix-Domain-Object cannot be found.', { stixObjectId });
  }
  verifyGrantableGroupInput(user, input);
  verifyOrganizationAccessSettingsInput(user, stixDomainObject, input);
  const scoreEditInput = input.find((e) => e.key === 'x_opencti_score');
  if (scoreEditInput) {
    const newScore = scoreEditInput.value[0];
    if (newScore !== null && newScore !== undefined && newScore !== '') {
      checkScore(newScore);
    }
  }
  // Validate specific relations, created by and markings
  const markingsInput = input.find((inputData) => inputData.key === INPUT_MARKINGS);
  if (markingsInput && markingsInput.value?.length > 0) {
    for (let index = 0; index < markingsInput.value.length; index += 1) {
      const markingId = markingsInput.value[index];
      await validateMarking(context, user, markingId);
    }
  }
  const createdByKey = input.find((inputData) => inputData.key === INPUT_CREATED_BY);
  if (createdByKey && createdByKey.value?.length > 0) {
    await validateCreatedBy(context, user, createdByKey.value[0]);
  }
  // Start the element edition
  const { element: updatedElem } = await updateAttribute(context, user, stixObjectId, ABSTRACT_STIX_DOMAIN_OBJECT, input, opts);
  // Objects removed from a covered container by a patch (bulk "remove from container" task, API clients)
  // may leave the assessed scope, so the has-covered relationships of the security coverage results must follow.
  if (COVERED_ENTITIES_TYPE.includes(stixDomainObject.entity_type)) {
    const removedObjectIds = input
      .filter((inputData) => inputData.key === INPUT_OBJECTS && inputData.operation === UPDATE_OPERATION_REMOVE)
      .flatMap((inputData) => inputData.value ?? []);
    if (removedObjectIds.length > 0) {
      // Values can be standard ids, resolve them since has-covered relationships are indexed on internal ids.
      // Only the types a has-covered can target are resolved (Artifact included), other removed objects are skipped.
      const removedEntities = await elFindByIds(context, user, removedObjectIds, { type: HAS_COVERED_TARGETS_TYPE, baseData: true });
      await removeHasCoveredForRemovedEntities(context, stixDomainObject.internal_id, removedEntities.map((entity) => entity.internal_id));
    }
  }
  // If indicator is score patched, we also patch the score of all observables attached to the indicator
  if (stixDomainObject.entity_type === ENTITY_TYPE_INDICATOR && input.key === 'x_opencti_score') {
    const observables = await fullEntitiesThroughRelationsToList(context, user, stixObjectId, RELATION_BASED_ON, ABSTRACT_STIX_CYBER_OBSERVABLE);
    await Promise.all(
      observables.map((observable) => updateAttribute(context, user, observable.id, ABSTRACT_STIX_CYBER_OBSERVABLE, input, opts)),
    );
  }
  // Check is a real update was done
  const updateWithoutMeta = R.pipe(R.omit(schemaRelationsRefDefinition.getInputNames(stixDomainObject.entity_type)))(updatedElem);
  const isUpdated = !R.equals(stixDomainObject, updateWithoutMeta);
  if (isUpdated) {
    // Refresh user sessions for organization authorities
    if (isNotEmptyField(updatedElem.authorized_authorities)) {
      const grantedGroupsInput = input.find((i) => i.key === 'grantable_groups');
      if (grantedGroupsInput) {
        const users = await storeLoadByIds(context, user, updatedElem.authorized_authorities, ENTITY_TYPE_USER);
        await notify(BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, users, user);
      }
    }
    return notify(BUS_TOPICS[ABSTRACT_STIX_DOMAIN_OBJECT].EDIT_TOPIC, updatedElem, user);
  }
  return updatedElem;
};

export const stixDomainObjectEditAuthorizedMembers = async (context, user, entityId, input) => {
  const entity = await findById(context, user, entityId);
  if (!entity) {
    throw FunctionalError('Cant find element to update', { entityId });
  }
  const args = {
    entityId,
    input,
    requiredCapabilities: ['KNOWLEDGE_KNUPDATE_KNMANAGEAUTHMEMBERS'],
    entityType: entity.entity_type,
    busTopicKey: ABSTRACT_STIX_DOMAIN_OBJECT,
  };
  return editAuthorizedMembers(context, user, args);
};

export const stixDomainObjectFileEdit = async (context, user, sdoId, { id, order, description, inCarousel }) => {
  const stixDomainObject = await storeLoadByIdWithRefs(context, user, sdoId);
  const files = stixDomainObject.x_opencti_files.map((file) => {
    if (file.id === id) {
      return { ...file, order, description, inCarousel };
    }
    return file;
  });
  const nonResolvedFiles = files.map((f) => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { [INPUT_MARKINGS]: markingInput, ...nonResolvedFile } = f;
    return nonResolvedFile;
  });
  const { element: updatedElement } = await updateAttributeFromLoadedWithRefs(context, user, stixDomainObject, { key: 'x_opencti_files', value: nonResolvedFiles });
  return notify(BUS_TOPICS[ABSTRACT_STIX_DOMAIN_OBJECT].EDIT_TOPIC, updatedElement, user);
};

// region context
export const stixDomainObjectCleanContext = async (context, user, stixDomainObjectId) => {
  await delEditContext(user, stixDomainObjectId);
  return storeLoadById(context, user, stixDomainObjectId, ABSTRACT_STIX_DOMAIN_OBJECT).then((stixDomainObject) => {
    return notify(BUS_TOPICS[ABSTRACT_STIX_DOMAIN_OBJECT].CONTEXT_TOPIC, stixDomainObject, user);
  });
};

export const stixDomainObjectEditContext = async (context, user, stixDomainObjectId, input) => {
  await setEditContext(user, stixDomainObjectId, input);
  return storeLoadById(context, user, stixDomainObjectId, ABSTRACT_STIX_DOMAIN_OBJECT).then((stixDomainObject) => {
    return notify(BUS_TOPICS[ABSTRACT_STIX_DOMAIN_OBJECT].CONTEXT_TOPIC, stixDomainObject, user);
  });
};
// endregion

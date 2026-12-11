import * as R from 'ramda';
import moment from 'moment/moment';
import { INTERNAL_USERS, isBypassUser, isUserHasCapability, KNOWLEDGE_ORGANIZATION_RESTRICT } from './access';
import { logApp } from '../config/conf';
import { storeFileConverter, uploadToStorage } from '../database/file-storage';
import path from 'path';
import { computeDateFromEventId, FROM_START_STR, truncate, UNTIL_END_STR, utcDate } from './format';
import { isEmptyField, isNotEmptyField, UPDATE_OPERATION_ADD, UPDATE_OPERATION_REPLACE } from '../database/utils';
import { hasSameSourceAlreadyUpdateThisScore, INDICATOR_DEFAULT_SCORE } from '../modules/indicator/indicator-utils';
import { creators as creatorsAttribute, customFieldValues, iAttributes, xOpenctiStixIds } from '../schema/attribute-definition';
import { generateStandardId } from '../schema/identifier';
import { ENTITY_TYPE_INDICATOR } from '../modules/indicator/indicator-types';
import { isObjectAttribute, schemaAttributesDefinition } from '../schema/schema-attributes';
import { foldSingleValueOperations, singleValueType } from './single-value';
import { schemaRelationsRefDefinition } from '../schema/schema-relationsRef';
import { isStixCoreRelationship } from '../schema/stixCoreRelationship';
import { ENTITY_TYPE_CONTAINER_OBSERVED_DATA } from '../schema/stixDomainObject';
import { externalReferences, objectLabel, RELATION_CREATED_BY, RELATION_GRANTED_TO } from '../schema/stixRefRelationship';
import { INPUT_MARKINGS } from '../schema/general';
import { isStixSightingRelationship } from '../schema/stixSightingRelationship';
import { FunctionalError } from '../config/errors';
import { getDraftContext } from './draftContext';
import { getDraftFilePrefix } from '../database/draft-utils';
import { pushAll } from './arrayUtil';
import { isCustomFieldValueKeptByRemove } from '../modules/customField/custom-field-validator';
import { dateForEndAttributes, dateForLimitsAttributes, dateForStartAttributes } from '../schema/fieldDataAdapter';

const ALIGN_OLDEST = 'oldest';
const ALIGN_NEWEST = 'newest';
const computeExtendedDateValues = (newValue, currentValue, mode) => {
  const newValueDate = moment(newValue);
  if (isNotEmptyField(currentValue)) {
    const currentValueDate = moment(currentValue);
    if (mode === ALIGN_OLDEST) {
      if (newValueDate.isBefore(currentValueDate)) {
        return { updated: true, date: newValueDate.utc().toISOString() };
      }
      return { updated: false, date: currentValueDate.utc().toISOString() };
    }
    if (mode === ALIGN_NEWEST) {
      if (newValueDate.isAfter(currentValueDate)) {
        return { updated: true, date: newValueDate.utc().toISOString() };
      }
      return { updated: false, date: currentValueDate.utc().toISOString() };
    }
  }
  return { updated: true, date: newValueDate.utc().toISOString() };
};

const isOutdatedUpdate = (context, element, attributeKey) => {
  if (context.eventId) {
    const attributesMap = new Map((element[iAttributes.name] ?? []).map((obj) => [obj.name, obj]));
    const { updated_at: lastAttributeUpdateDate } = attributesMap.get(attributeKey) ?? {};
    if (lastAttributeUpdateDate) {
      try {
        const eventDate = computeDateFromEventId(context.eventId);
        return utcDate(lastAttributeUpdateDate).isAfter(eventDate);
      } catch (_e) {
        logApp.error('Error evaluating event id', { key: attributeKey, event_id: context.eventId });
      }
    }
  }
  return false;
};

const buildAttributeUpdate = (isFullSync, attribute, currentData, inputData) => { // upsertOperations
  const inputs = [];
  const fieldKey = attribute.name;
  if (attribute.multiple) {
    const operation = isFullSync ? UPDATE_OPERATION_REPLACE : UPDATE_OPERATION_ADD;
    // Only add input in case of replace or when we really need to add something
    if (operation === UPDATE_OPERATION_REPLACE || (operation === UPDATE_OPERATION_ADD && isNotEmptyField(inputData))) {
      inputs.push({ key: fieldKey, value: inputData ?? [], operation });
    }
  } else if (isObjectAttribute(fieldKey)) {
    if (isNotEmptyField(inputData)) {
      const mergedDict = R.mergeAll([currentData, inputData]);
      inputs.push({ key: fieldKey, value: [mergedDict] });
    } else if (isFullSync) { // We only allowed removal for full synchronization
      inputs.push({ key: fieldKey, value: [inputData] });
    }
  } else {
    inputs.push({ key: fieldKey, value: [inputData] });
  }
  return inputs;
};

const preserveIndicatorLifecycleAndValidityMetadata = (updatePatch, resolvedElement) => {
  Object.assign(updatePatch, {
    x_opencti_score: resolvedElement.x_opencti_score,
    valid_from: resolvedElement.valid_from,
    valid_until: resolvedElement.valid_until,
    revoked: resolvedElement.revoked,
    decay_base_score: resolvedElement.decay_base_score,
    decay_base_score_date: resolvedElement.decay_base_score_date,
    decay_applied_rule: resolvedElement.decay_applied_rule,
    decay_next_reaction_date: resolvedElement.decay_next_reaction_date,
    decay_exclusion_applied_rule: resolvedElement.decay_exclusion_applied_rule,
  });
  // Do not include decay_history in this guard to avoid accidental replace-to-empty in synchronized upsert.
  delete updatePatch.decay_history;
};

// An input without confidence keeps the existing confidence: confidenceLevelToApply only controls the upsert
// An element without confidence still receives one, as in a standard update
const applyConfidenceForUpsert = (updatePatch, resolvedElement, basePatch, confidenceLevelToApply) => {
  if (isNotEmptyField(basePatch.confidence) || isEmptyField(resolvedElement.confidence)) {
    updatePatch.confidence = confidenceLevelToApply;
  }
};

export const buildUpdatePatchForUpsert = (user, resolvedElement, type, basePatch, confidenceForUpsert) => {
  const updatePatch = { ...basePatch };
  const { confidenceLevelToApply, isConfidenceMatch } = confidenceForUpsert;
  // Handle attributes updates
  if (isNotEmptyField(basePatch.stix_id) || isNotEmptyField(basePatch.x_opencti_stix_ids)) {
    const possibleNewStandardId = generateStandardId(type, basePatch);
    const isStandardWillChange = resolvedElement.standard_id !== possibleNewStandardId;
    const rejectedIds = isStandardWillChange && isConfidenceMatch ? [resolvedElement.standard_id, possibleNewStandardId] : [resolvedElement.standard_id];
    const ids = [...(basePatch.x_opencti_stix_ids || [])];
    if (isNotEmptyField(basePatch.stix_id) && !rejectedIds.includes(basePatch.stix_id) && !ids.includes(basePatch.stix_id)) {
      ids.push(basePatch.stix_id);
    }
    if (ids.length > 0) {
      updatePatch.x_opencti_stix_ids = ids;
    }
  }
  // Cumulate creator id
  if (!INTERNAL_USERS[user.id] && !user.no_creators) {
    updatePatch.creator_id = [user.id];
  }
  // Handle "created" upsert
  // Only upsert created if before the existing one
  if (isNotEmptyField(updatePatch.created)) {
    const { date: alignedCreated } = computeExtendedDateValues(updatePatch.created, resolvedElement.created, ALIGN_OLDEST);
    updatePatch.created = alignedCreated;
  }
  // Handle "x_opencti_modified_at" upsert
  // Only upsert modified if after the existing one
  if (isNotEmptyField(updatePatch.x_opencti_modified_at)) {
    const { date: alignedModified } = computeExtendedDateValues(updatePatch.x_opencti_modified_at, resolvedElement.x_opencti_modified_at, ALIGN_NEWEST);
    updatePatch.x_opencti_modified_at = alignedModified;
  }
  // Upsert observed data count and times extensions
  if (type === ENTITY_TYPE_CONTAINER_OBSERVED_DATA) {
    const { date: cFo, updated: isCFoUpdated } = computeExtendedDateValues(updatePatch.first_observed, resolvedElement.first_observed, ALIGN_OLDEST);
    const { date: cLo, updated: isCLoUpdated } = computeExtendedDateValues(updatePatch.last_observed, resolvedElement.last_observed, ALIGN_NEWEST);
    updatePatch.first_observed = cFo;
    updatePatch.last_observed = cLo;
    // Only update number_observed if part of the relation dates change
    if (isCFoUpdated || isCLoUpdated) {
      updatePatch.number_observed = resolvedElement.number_observed + updatePatch.number_observed;
    }
    // number_seen counts observation events: accumulate on every upsert, defaulting the increment to 1
    // (unlike number_observed which is the total count and only accumulates when the observation window changes)
    // Like number_observed, the computed counters are then subject to the standard confidence-level upsert policy
    // applied by generateAttributesInputsForUpsert: a lower confidence ingestion does not override existing counters
    const incomingNumberSeen = isNotEmptyField(updatePatch.number_seen) ? updatePatch.number_seen : 1;
    const existingNumberSeen = isNotEmptyField(resolvedElement.number_seen) ? resolvedElement.number_seen : 1;
    updatePatch.number_seen = existingNumberSeen + incomingNumberSeen;
    // max_distinct_count keeps the maximum number of distinct sources (users/endpoints)
    // having observed the data at a single point in time
    if (isNotEmptyField(updatePatch.max_distinct_count) || isNotEmptyField(resolvedElement.max_distinct_count)) {
      updatePatch.max_distinct_count = Math.max(updatePatch.max_distinct_count ?? 0, resolvedElement.max_distinct_count ?? 0);
    }
  }
  if (type === ENTITY_TYPE_INDICATOR) {
    if (!isConfidenceMatch) {
      logApp.debug(
        '[OPENCTI][DECAY] on upsert indicator with insufficient confidence, preserve lifecycle and validity metadata',
        {
          elementScore: resolvedElement.x_opencti_score,
          patchScore: updatePatch.x_opencti_score,
        },
      );
      preserveIndicatorLifecycleAndValidityMetadata(updatePatch, resolvedElement);
      applyConfidenceForUpsert(updatePatch, resolvedElement, basePatch, confidenceLevelToApply);
      return updatePatch;
    }
    // Guard for decay-excluded indicators: when the score is unchanged, preserve valid_until,
    // revoked and x_opencti_score. Mirrors the editField early-return in indicator-domain.ts
    // for excluded indicators (asymmetry reported in issue #16365).
    if (resolvedElement.decay_exclusion_applied_rule) {
      const isLiveScoreUnchanged = updatePatch.x_opencti_score === resolvedElement.x_opencti_score;
      if (isLiveScoreUnchanged) {
        logApp.debug(
          '[OPENCTI][DECAY] on upsert excluded indicator, skip valid_until/revoked update, keep existing values',
          { elementScore: resolvedElement.x_opencti_score, patchScore: updatePatch.x_opencti_score },
        );
        updatePatch.x_opencti_score = resolvedElement.x_opencti_score;
        updatePatch.valid_from = resolvedElement.valid_from;
        updatePatch.valid_until = resolvedElement.valid_until;
        updatePatch.revoked = resolvedElement.revoked;
      }
    } else if (resolvedElement.decay_applied_rule) {
      // Do not compute decay again when:
      // - base score does not change (indicator is still at its initial score, decay not started yet)
      const isScoreInUpsertSameAsBaseScore = updatePatch.decay_base_score === resolvedElement.decay_base_score && updatePatch.decay_base_score === resolvedElement.x_opencti_score;
      // - same userId has already updated to the same score previously
      const hasSameScoreChangedBySameSource = hasSameSourceAlreadyUpdateThisScore(user.id, updatePatch.x_opencti_score, resolvedElement.decay_history);
      // - the live score in the upsert is identical to the current live score (e.g. a Playbook re-ingesting
      //   the indicator bundle without any score change — the bundle carries the current decayed score,
      //   not the original base score, so addIndicator incorrectly computes a new decay start from it)
      const isLiveScoreUnchanged = updatePatch.x_opencti_score === resolvedElement.x_opencti_score;
      if (isScoreInUpsertSameAsBaseScore || hasSameScoreChangedBySameSource || isLiveScoreUnchanged) {
        logApp.debug(
          `[OPENCTI][DECAY] on upsert indicator skip decay, do not change score, keep:${resolvedElement.x_opencti_score}`,
          {
            elementScore: resolvedElement.x_opencti_score,
            patchScore: updatePatch.x_opencti_score,
            isScoreInUpsertSameAsBaseScore,
            hasSameScoreChangedBySameSource,
            isLiveScoreUnchanged,
          },
        );
        // don't reset score, valid_from & valid_until
        updatePatch.x_opencti_score = resolvedElement.x_opencti_score; // don't change the score
        updatePatch.valid_from = resolvedElement.valid_from;
        updatePatch.valid_until = resolvedElement.valid_until;
        // don't reset decay attributes
        updatePatch.revoked = resolvedElement.revoked;
        updatePatch.decay_base_score = resolvedElement.decay_base_score; // preserve the original base score
        updatePatch.decay_base_score_date = resolvedElement.decay_base_score_date;
        updatePatch.decay_applied_rule = resolvedElement.decay_applied_rule;
        updatePatch.decay_history = []; // History is multiple, forcing to empty array will prevent any modification
        updatePatch.decay_next_reaction_date = resolvedElement.decay_next_reaction_date;
      } else {
        // As base_score has changed, decay will be reset by upsert
        logApp.debug(
          '[OPENCTI][DECAY] Decay is restarted',
          {
            elementScore: resolvedElement.x_opencti_score,
            initialPatchScore: basePatch.x_opencti_score,
            updatePatchScore: updatePatch.x_opencti_score,
          },
        );
      }
    }

    // When revoke is updated to true => false, we need to reset score to a valid score if no score in input
    if (resolvedElement.revoked === true && basePatch.revoked === false) {
      if (!updatePatch.x_opencti_score) {
        if (resolvedElement.decay_applied_rule) {
          updatePatch.x_opencti_score = resolvedElement.decay_base_score > INDICATOR_DEFAULT_SCORE ? resolvedElement.decay_base_score : INDICATOR_DEFAULT_SCORE;
        } else {
          updatePatch.x_opencti_score = INDICATOR_DEFAULT_SCORE;
        }
      }
    }
  }
  // Upsert relations with times extensions
  if (isStixCoreRelationship(type)) {
    const { date: cStartTime } = computeExtendedDateValues(updatePatch.start_time, resolvedElement.start_time, ALIGN_OLDEST);
    const { date: cStopTime } = computeExtendedDateValues(updatePatch.stop_time, resolvedElement.stop_time, ALIGN_NEWEST);
    updatePatch.start_time = cStartTime;
    updatePatch.stop_time = cStopTime;
  }
  if (isStixSightingRelationship(type)) {
    const { date: cFs, updated: isCFsUpdated } = computeExtendedDateValues(updatePatch.first_seen, resolvedElement.first_seen, ALIGN_OLDEST);
    const { date: cLs, updated: isCLsUpdated } = computeExtendedDateValues(updatePatch.last_seen, resolvedElement.last_seen, ALIGN_NEWEST);
    updatePatch.first_seen = cFs;
    updatePatch.last_seen = cLs;
    if (isCFsUpdated || isCLsUpdated) {
      updatePatch.attribute_count = resolvedElement.attribute_count + updatePatch.attribute_count;
    }
  }
  // region confidence control / upsert
  applyConfidenceForUpsert(updatePatch, resolvedElement, basePatch, confidenceLevelToApply);
  // note that if the existing data has no confidence (null) it will still be updated below, even if isConfidenceMatch = false
  // endregion
  return updatePatch;
};

const generateFileInputsForUpsert = async (context, user, resolvedElement, updatePatch, confidenceForUpsert) => {
  const { isConfidenceMatch } = confidenceForUpsert;
  const inputs = [];

  // Collect all files to upload (both plural 'files' and singular 'file' for backward compatibility)
  const filesToUpload = [];
  if (!isEmptyField(updatePatch.files) && Array.isArray(updatePatch.files)) {
    const filesMarkings = updatePatch.filesMarkings || [];
    const noTriggerImportArr = updatePatch.noTriggerImport || [];
    const embeddedArr = updatePatch.embedded || [];
    for (let i = 0; i < updatePatch.files.length; i += 1) {
      const fileInput = updatePatch.files[i];
      // Use snake_case to match storage API parameter naming
      const file_markings = filesMarkings[i] || updatePatch.objectMarking?.map(({ id }) => id);
      // If the array is shorter than files, reuse the last provided value (backward compat: single value applies to all)
      const fileNoTriggerImport = noTriggerImportArr[Math.min(i, noTriggerImportArr.length - 1)] ?? false;
      const fileEmbedded = embeddedArr[Math.min(i, embeddedArr.length - 1)] ?? false;
      filesToUpload.push({ file: fileInput, markings: file_markings, noTriggerImport: fileNoTriggerImport, embedded: fileEmbedded });
    }
  }
  // Handle single file upload (backward compatibility)
  // Propagate noTriggerImport/embedded from input, handling both scalar and array forms
  if (!isEmptyField(updatePatch.file)) {
    const file_markings = isNotEmptyField(updatePatch.fileMarkings) ? updatePatch.fileMarkings : updatePatch.objectMarking?.map(({ id }) => id);
    const singleNoTrigger = Array.isArray(updatePatch.noTriggerImport) ? (updatePatch.noTriggerImport[0] ?? false) : (updatePatch.noTriggerImport ?? false);
    const singleEmbedded = Array.isArray(updatePatch.embedded) ? (updatePatch.embedded[0] ?? false) : (updatePatch.embedded ?? false);
    filesToUpload.push({ file: updatePatch.file, markings: file_markings, noTriggerImport: singleNoTrigger, embedded: singleEmbedded });
  }

  if (filesToUpload.length === 0) {
    return inputs;
  }

  // Build a map of existing files by their full ID (path) for conflict detection
  const existingFiles = resolvedElement.x_opencti_files ?? [];
  const existingFilesById = new Map(existingFiles.map((f) => [f.id, f]));

  const newFiles = []; // Files that didn't exist on entity before
  const replacedFiles = []; // Files that replace existing ones

  // Handle draft context - files in draft have a prefix added to their path
  const draftContext = getDraftContext(context, user);

  for (let i = 0; i < filesToUpload.length; i += 1) {
    const { file: fileInput, markings: file_markings, noTriggerImport, embedded } = filesToUpload[i];
    const { filename } = await fileInput;
    // Use embedded prefix for embedded files (same as stixCoreObjectImportPush)
    const prefix = embedded ? 'embedded' : 'import';
    const filePath = `${prefix}/${resolvedElement.entity_type}/${resolvedElement.internal_id}`;
    // Build the exact same key that file-storage.ts uses (truncated + lowercased)
    const truncatedFileName = `${truncate(path.parse(filename).name, 200, false)}${truncate(path.parse(filename).ext, 10, false)}`;
    let fileKey = `${filePath}/${truncatedFileName.toLowerCase()}`;
    // In draft context, files are stored with a prefix - match that for conflict detection
    if (draftContext) {
      const draftPrefix = getDraftFilePrefix(draftContext);
      fileKey = `${draftPrefix}${fileKey}`;
    }

    // Check if file already exists on this entity by matching the full file ID
    const existingFile = existingFilesById.get(fileKey);
    const fileAlreadyExistsOnEntity = isNotEmptyField(existingFile);

    // Apply confidence-based conflict resolution for files:
    // - NEW files (file doesn't exist on entity): ALWAYS allowed regardless of confidence level
    //   This follows the principle that adding new data (like filling empty fields) should not require higher confidence
    // - EXISTING files (file already exists on entity): only REPLACE if confidence matches (isConfidenceMatch)
    //   Replacing existing data requires sufficient confidence to overwrite
    if (fileAlreadyExistsOnEntity && !isConfidenceMatch) {
      // File exists but confidence is lower - skip replacing this file
      logApp.info('Skipping file replacement due to insufficient confidence', { filename, entity_id: resolvedElement.internal_id });
      continue;
    }

    const { upload: uploadedFile, untouched } = await uploadToStorage(context, user, filePath, fileInput, {
      entity: resolvedElement,
      file_markings,
      noTriggerImport,
    });

    if (untouched && fileAlreadyExistsOnEntity) {
      const existingMarkings = (existingFile.file_markings ?? []).sort();
      const newMarkings = (file_markings ?? []).sort();
      const markingsChanged = !R.equals(existingMarkings, newMarkings);

      if (markingsChanged) {
        const { [INPUT_MARKINGS]: _, ...existingFileWithoutMarkings } = existingFile;
        const updatedFile = { ...existingFileWithoutMarkings, file_markings: newMarkings };
        replacedFiles.push(updatedFile);
      }
      // If markings are the same, skip entirely
      continue;
    }

    const convertedFile = storeFileConverter(user, uploadedFile);
    // Track whether this is a new file or a replacement for proper history message
    if (fileAlreadyExistsOnEntity) {
      logApp.info('Replacing existing file on entity', { filename, entity_id: resolvedElement.internal_id });
      replacedFiles.push(convertedFile);
    } else {
      // New file added - this works regardless of confidence level
      logApp.info('Adding new file to entity', { filename, entity_id: resolvedElement.internal_id });
      newFiles.push(convertedFile);
    }
  }

  const allUploadedFiles = [...newFiles, ...replacedFiles];
  if (allUploadedFiles.length > 0) {
    const allUploadedFileIds = new Set(allUploadedFiles.map((f) => f.id));
    const filteredExistingFiles = existingFiles
      .filter((f) => !allUploadedFileIds.has(f.id))
      .map((f) => {
        const { [INPUT_MARKINGS]: _, ...fileWithoutMarkings } = f;
        return fileWithoutMarkings;
      });

    const fileImpact = {
      key: 'x_opencti_files',
      value: [...filteredExistingFiles, ...allUploadedFiles],
      operation: UPDATE_OPERATION_REPLACE,
    };
    inputs.push(fileImpact);
  }

  return inputs;
};

const mergeUpsertOperations = (upsertKey, elementCurrentValue, upsertOperations) => {
  const currentValue = elementCurrentValue ?? [];
  const currentValueArray = Array.isArray(currentValue) ? currentValue : [currentValue];
  let mergedUpsertOperationValue = [...currentValueArray];
  let mergedUpsertOperationOperation;
  for (let i = 0; i < upsertOperations.length; i++) {
    const { operation: currentUpsertOperation, value: currentUpsertValue } = upsertOperations[i];
    if (currentUpsertOperation === 'remove') {
      // filter values to remove from current values in DB
      mergedUpsertOperationValue = mergedUpsertOperationValue.filter((e) =>
        !currentUpsertValue?.includes(e) && (!e?.id || !currentUpsertValue?.some((u) => u?.id === e?.id)),
      );
      mergedUpsertOperationOperation = 'replace';
    } else if (currentUpsertOperation === 'replace') {
      // replace current values in DB with upsert values
      mergedUpsertOperationValue = [...(currentUpsertValue ?? [])];
      mergedUpsertOperationOperation = 'replace';
    } else if (currentUpsertOperation === 'add') {
      // add upsert operation values to final patch values first
      pushAll(mergedUpsertOperationValue, (currentUpsertValue ?? []));
      mergedUpsertOperationOperation = (!mergedUpsertOperationOperation || mergedUpsertOperationOperation === 'add') ? 'add' : 'replace';
    }
  }
  return { key: upsertKey, operation: mergedUpsertOperationOperation, value: mergedUpsertOperationValue };
};

export const mergeUpsertInput = (elementCurrentValue, upsertValue, updatePatchInput, upsertOperation) => {
  const finalPatchInput = { ...updatePatchInput };
  // for now we only handle 'add' operations coming from updatePatchInput for multiple attributes
  // we need to first apply the upsertOperation on element then the updatePatchInput
  if (updatePatchInput.operation === 'add' && upsertOperation?.operation) {
    let currentValueArray = elementCurrentValue ?? [];
    currentValueArray = Array.isArray(currentValueArray) ? currentValueArray : [currentValueArray];
    let finalPatchValue = [...currentValueArray];
    if (upsertOperation.operation === 'remove') {
      // filter values to remove from current values in DB
      finalPatchValue = finalPatchValue.filter((e) => !upsertOperation.value?.includes(e) && (!e?.id || !upsertOperation.value?.some((u) => u?.id === e?.id)));
      finalPatchInput.operation = 'replace';
    } else if (upsertOperation.operation === 'replace') {
      // replace current values in DB with upsert values
      finalPatchValue = [...(upsertOperation?.value ?? [])];
      finalPatchInput.operation = 'replace';
    } else if (upsertOperation.operation === 'add') {
      // add upsert operation values to final patch values first
      finalPatchValue = [...(upsertOperation.value ?? [])];
      finalPatchInput.operation = 'add';
    }
    // add updatePatchInput values coming from upsert
    if (updatePatchInput.value?.length > 0) {
      pushAll(finalPatchValue, updatePatchInput.value);
    }
    // keep only unique values
    let finalDedupedPatchValuesMap = new Map();
    for (let i = 0; i < finalPatchValue.length; i++) {
      const currentPatchValue = finalPatchValue[i];
      if (!finalDedupedPatchValuesMap.has(currentPatchValue) && !finalDedupedPatchValuesMap.has(currentPatchValue?.id)) {
        if (currentPatchValue?.id) {
          finalDedupedPatchValuesMap.set(currentPatchValue.id, currentPatchValue);
        } else {
          finalDedupedPatchValuesMap.set(currentPatchValue, currentPatchValue);
        }
      }
    }
    // we replace current values
    finalPatchInput.value = Array.from(finalDedupedPatchValuesMap.values());
  }
  return finalPatchInput;
};

// Custom field values have no id: their upsert operations are scoped to the fields they carry (field_id).
// replace sets a field to exactly the given value, remove clears it (or only the given multi_select options, or only if it holds the given value),
// add merges it (multi_select options united).
// The bundle values of the other fields are upserted as usual, then the whole array is replaced.
export const mergeCustomFieldValuesUpsert = (elementCurrentValue, updatePatchInput, upsertOperations) => {
  if (updatePatchInput && updatePatchInput.operation !== UPDATE_OPERATION_ADD) {
    return updatePatchInput;
  }
  const unionSelectValues = (existing, incoming) => (Array.isArray(existing?.select_values) && Array.isArray(incoming.select_values)
    ? { ...incoming, select_values: R.uniq([...existing.select_values, ...incoming.select_values]) }
    : incoming);
  const valuesByFieldId = new Map((elementCurrentValue ?? []).map((v) => [v.field_id, v]));
  const operatedFieldIds = new Set();
  for (let i = 0; i < upsertOperations.length; i += 1) {
    const { operation, value } = upsertOperations[i];
    const entries = (value ?? []).filter((entry) => entry?.field_id);
    for (let j = 0; j < entries.length; j += 1) {
      const entry = entries[j];
      operatedFieldIds.add(entry.field_id);
      const existing = valuesByFieldId.get(entry.field_id);
      if (operation === 'remove') {
        // A remove carrying select_values only removes these options of the multi_select,
        // one carrying the value of a single-value field leaves another value as is
        const remainingOptions = Array.isArray(entry.select_values) && entry.select_values.length > 0 && Array.isArray(existing?.select_values)
          ? existing.select_values.filter((option) => !entry.select_values.includes(option))
          : [];
        if (remainingOptions.length > 0) {
          valuesByFieldId.set(entry.field_id, { ...existing, select_values: remainingOptions });
        } else if (!isCustomFieldValueKeptByRemove(entry, existing)) {
          valuesByFieldId.delete(entry.field_id);
        }
      } else if (operation === 'replace') {
        valuesByFieldId.set(entry.field_id, entry);
      } else if (operation === 'add') {
        valuesByFieldId.set(entry.field_id, unionSelectValues(valuesByFieldId.get(entry.field_id), entry));
      }
    }
  }
  // The upsert operations take precedence over the bundle values of the same field
  const patchValues = (updatePatchInput?.value ?? []).filter((entry) => !operatedFieldIds.has(entry.field_id));
  for (let i = 0; i < patchValues.length; i += 1) {
    const entry = patchValues[i];
    valuesByFieldId.set(entry.field_id, unionSelectValues(valuesByFieldId.get(entry.field_id), entry));
  }
  return { key: customFieldValues.name, operation: UPDATE_OPERATION_REPLACE, value: Array.from(valuesByFieldId.values()) };
};

/**
 * should return a merged inputs list with only one element per key
 *
 * @param resolvedElement (element from DB)
 * @param updatePatch (element from bundle)
 * @param updatePatchInputs : array inputs generated from updatePatch (from element in bundle)
 * @param upsertOperations : array inputs from upsertOperations in bundle
 */
// Only registered attributes: references (labels, markings...) are not schema attributes and keep the array merge
const isSingleValueAttribute = (entityType, key) => {
  const definition = schemaAttributesDefinition.getAttribute(entityType, key);
  return !!definition && !definition.multiple && !isObjectAttribute(key);
};

export const mergeUpsertInputs = (resolvedElement, updatePatch, updatePatchInputs, upsertOperations) => {
  // we want only to call this method for remove or replace operations that should happen on arrays
  if (!upsertOperations || upsertOperations.length === 0) {
    return updatePatchInputs;
  }

  const updatePatchInputsMap = new Map(updatePatchInputs.map((input) => [input.key, input]));
  const upsertOperationsByKeyMap = new Map();
  for (let i = 0; i < upsertOperations.length; i += 1) {
    const currentUpsertOperation = upsertOperations[i];
    if (upsertOperationsByKeyMap.has(currentUpsertOperation.key)) {
      upsertOperationsByKeyMap.get(currentUpsertOperation.key).push(currentUpsertOperation);
    } else {
      upsertOperationsByKeyMap.set(currentUpsertOperation.key, [currentUpsertOperation]);
    }
  }
  const upsertOperationsKeys = Array.from(upsertOperationsByKeyMap.keys());
  for (let i = 0; i < upsertOperationsKeys.length; i += 1) {
    const upsertOperationKey = upsertOperationsKeys[i];
    const elementCurrentValue = resolvedElement[upsertOperationKey];
    const upsertOperationValues = upsertOperationsByKeyMap.get(upsertOperationKey);
    if (upsertOperationKey === customFieldValues.name) {
      const mergedInput = mergeCustomFieldValuesUpsert(elementCurrentValue, updatePatchInputsMap.get(upsertOperationKey), upsertOperationValues);
      updatePatchInputsMap.set(upsertOperationKey, mergedInput);
      continue;
    }
    let finalUpsertOperation;
    if (upsertOperationValues.length > 1 && resolvedElement.entity_type && isSingleValueAttribute(resolvedElement.entity_type, upsertOperationKey)) {
      // A single value: the operations are folded on it as the write does, the result is a replace (a remove depends on the value it holds)
      const folded = foldSingleValueOperations(singleValueType(upsertOperationKey), elementCurrentValue, upsertOperationValues);
      finalUpsertOperation = { key: upsertOperationKey, operation: UPDATE_OPERATION_REPLACE, value: folded === undefined ? [] : [folded] };
    } else if (upsertOperationValues.length > 1) {
      finalUpsertOperation = mergeUpsertOperations(upsertOperationKey, elementCurrentValue, upsertOperationValues);
    } else {
      finalUpsertOperation = upsertOperationValues[0];
    }
    if (updatePatchInputsMap.has(upsertOperationKey)) {
      const updatePatchInput = updatePatchInputsMap.get(upsertOperationKey);
      const elementCurrentValue = resolvedElement[upsertOperationKey];
      const upsertValue = updatePatch[upsertOperationKey];
      const mergedInput = mergeUpsertInput(elementCurrentValue, upsertValue, updatePatchInput, finalUpsertOperation);
      updatePatchInputsMap.set(upsertOperationKey, mergedInput); // replace updatePatchInput
    } else {
      updatePatchInputsMap.set(upsertOperationKey, finalUpsertOperation); // just add the upsert operation
    }
  }
  return Array.from(updatePatchInputsMap.values());
};

// A start or end limit date (first_seen, last_seen, start_time, stop_time, valid_from, valid_until, first_observed, last_observed)
// equal to its FROM_START / UNTIL_END sentinel carries no information: it is the default the creation path writes when the
// producer gave no date (domain add functions, client libraries sending nothing for a missing STIX field).
export const isDateLimitSentinel = (attributeKey, inputData) => {
  if (!dateForLimitsAttributes.includes(attributeKey) || isEmptyField(inputData) || Array.isArray(inputData)) {
    return false;
  }
  const date = utcDate(inputData);
  if (!date.isValid()) {
    return false;
  }
  const isoDate = date.toISOString();
  return (dateForStartAttributes.includes(attributeKey) && isoDate === FROM_START_STR)
    || (dateForEndAttributes.includes(attributeKey) && isoDate === UNTIL_END_STR);
};

const LIMIT_DATE_PAIRS = {
  first_seen: 'last_seen',
  last_seen: 'first_seen',
  start_time: 'stop_time',
  stop_time: 'start_time',
  valid_from: 'valid_until',
  valid_until: 'valid_from',
  first_observed: 'last_observed',
  last_observed: 'first_observed',
};

// Keeping the stored date instead of a sentinel input is only safe when the stored date still bounds the period the
// upsert produces: a start date moved after the stored end (or an end moved before the stored start) needs the sentinel,
// else the update is rejected for an inverted period (e.g. an expired decay-excluded indicator upserted with a later
// valid_from and no valid_until, issue #19796).
export const isStoredLimitDateKeptValid = (attributeKey, resolvedElement, updatePatch) => {
  const pairKey = LIMIT_DATE_PAIRS[attributeKey];
  const storedValue = resolvedElement[attributeKey];
  if (!pairKey || isEmptyField(storedValue)) {
    return true;
  }
  const patchPairValue = updatePatch[pairKey];
  const isPairMoved = pairKey in updatePatch && isNotEmptyField(patchPairValue) && !isDateLimitSentinel(pairKey, patchPairValue);
  const pairValue = isPairMoved ? patchPairValue : resolvedElement[pairKey];
  if (isEmptyField(pairValue)) {
    return true;
  }
  const storedDate = utcDate(storedValue);
  const pairDate = utcDate(pairValue);
  if (!storedDate.isValid() || !pairDate.isValid()) {
    return true;
  }
  return dateForStartAttributes.includes(attributeKey) ? !storedDate.isAfter(pairDate) : !storedDate.isBefore(pairDate);
};

export const generateAttributesInputsForUpsert = (context, _user, resolvedElement, type, updatePatch, confidenceForUpsert) => {
  const { isConfidenceMatch } = confidenceForUpsert;
  // -- Upsert attributes
  const inputs = [];
  const attributes = Array.from(schemaAttributesDefinition.getAttributes(type).values());
  for (let attrIndex = 0; attrIndex < attributes.length; attrIndex += 1) {
    const attribute = attributes[attrIndex];
    const attributeKey = attribute.name;
    const isInputAvailable = attributeKey in updatePatch;
    if (isInputAvailable) { // The attribute is explicitly available in the patch
      const inputData = updatePatch[attributeKey];
      const isOutDatedModification = isOutdatedUpdate(context, resolvedElement, attributeKey);
      const isStructuralUpsert = attributeKey === xOpenctiStixIds.name || attributeKey === creatorsAttribute.name; // Ids and creators consolidation is always granted
      const isFullSync = context.synchronizedUpsert || attribute.upsert_force_replace; // In case of full synchronization or force full upsert, just update the data
      const isInputWithData = typeof inputData === 'string' ? isNotEmptyField(inputData.trim()) : isNotEmptyField(inputData);
      const isCurrentlyEmpty = isEmptyField(resolvedElement[attributeKey]) && isInputWithData; // If the element current data is empty, we always expect to put the value
      // Field can be upsert if:
      // 1. Confidence is correct
      // 2. Attribute is declared upsert=true in the schema
      // 3. Data from the inputs is not empty to prevent any data cleaning
      // 4. Data is not a start/end limit sentinel: a sentinel means 'no date given' and must never overwrite a stored date.
      //    A full synchronization (synchronized-upsert header) or a forced replace keeps its full-replace semantics.
      //    The sentinel is still applied when the stored date would no longer bound the new period (start after end).
      const isSentinelInput = isDateLimitSentinel(attributeKey, inputData) && isStoredLimitDateKeptValid(attributeKey, resolvedElement, updatePatch);
      const canBeUpsert = isConfidenceMatch && attribute.upsert && isInputWithData && !isSentinelInput;
      // Upsert will be done if upsert is well-defined but also in full synchro mode or if the current value is empty
      if (!isOutDatedModification) {
        if (isStructuralUpsert || canBeUpsert || isFullSync || isCurrentlyEmpty) {
          pushAll(inputs, buildAttributeUpdate(isFullSync, attribute, resolvedElement[attributeKey], inputData));
        }
      } else {
        logApp.info('Discarding outdated attribute update mutation', { key: attributeKey });
      }
    }
  }
  return inputs;
};

export const generateRefsInputsForUpsert = (context, user, resolvedElement, _type, updatePatch, confidenceForUpsert, validEnterpriseEdition) => {
  const { isConfidenceMatch, isConfidenceUpper } = confidenceForUpsert;
  const inputs = [];
  const metaInputFields = schemaRelationsRefDefinition.getRelationsRef(resolvedElement.entity_type).map((ref) => ref.name);
  for (let fieldIndex = 0; fieldIndex < metaInputFields.length; fieldIndex += 1) {
    const inputField = metaInputFields[fieldIndex];
    const relDef = schemaRelationsRefDefinition.getRelationRef(resolvedElement.entity_type, inputField);
    const isInputAvailable = inputField in updatePatch;
    if (isInputAvailable) {
      const patchInputData = updatePatch[inputField];
      const isInputWithData = isNotEmptyField(patchInputData);
      const isUpsertSynchro = context.synchronizedUpsert;
      const isOutDatedModification = isOutdatedUpdate(context, resolvedElement, inputField);
      if (!isOutDatedModification) {
        if (relDef.multiple) {
          const currentData = resolvedElement[relDef.databaseName] ?? [];
          const currentDataSet = new Set(currentData);
          const isCurrentWithData = isNotEmptyField(currentData);
          const fullPatchInputData = patchInputData ?? [];
          const fullPatchInputDataSet = new Set(fullPatchInputData.map((i) => i.internal_id));
          // Specific case for organization restriction, has EE must be activated.
          // If not supported, upsert of organization is not applied
          const isUserCanManipulateGrantedRefs = isUserHasCapability(user, KNOWLEDGE_ORGANIZATION_RESTRICT) && validEnterpriseEdition === true;
          const allowedOperation = relDef.databaseName !== RELATION_GRANTED_TO || (relDef.databaseName === RELATION_GRANTED_TO && isUserCanManipulateGrantedRefs);
          const inputToCurrentDiff = fullPatchInputData.filter((target) => !currentDataSet.has(target.internal_id));
          const currentToInputDiff = currentData.filter((current) => !fullPatchInputDataSet.has(current));
          // If expected data is different from current data
          if (allowedOperation && (inputToCurrentDiff.length + currentToInputDiff.length) > 0) {
            // In full synchro, just replace everything
            if (isUpsertSynchro) {
              inputs.push({ key: inputField, value: fullPatchInputData, operation: UPDATE_OPERATION_REPLACE });
            } else {
              const fillEmptyData = isInputWithData && !isCurrentWithData;
              const hasDataDifferential = isCurrentWithData && isInputWithData && inputToCurrentDiff.length > 0;
              const isAllowedAddRefWithoutConfidence = relDef.name === objectLabel.name || relDef.name === externalReferences.name;
              const isConfidenceAllowed = isConfidenceMatch || isAllowedAddRefWithoutConfidence;
              if ((hasDataDifferential && isConfidenceAllowed) || fillEmptyData) {
                // If data is provided, different from existing data, and of higher confidence
                // OR if existing data is empty and data is provided (even if lower confidence, it's better than nothing),
                // --> apply an add operation
                inputs.push({ key: inputField, value: inputToCurrentDiff, operation: UPDATE_OPERATION_ADD });
              }
            }
          }
        } else { // not multiple
          // If expected data is different from current data...
          const currentData = resolvedElement[relDef.databaseName];
          const isCurrentEmptyData = isEmptyField(currentData);
          const isInputDifferentFromCurrent = !R.equals(currentData, patchInputData);
          // ... and data can be updated:
          // forced synchro
          // OR the field is currently null (auto consolidation)
          // OR the confidence matches
          // To prevent too much flickering on multi sources the created-by will be replaced only for strict upper confidence
          const isProtectedCreatedBy = relDef.databaseName === RELATION_CREATED_BY && !isCurrentEmptyData && !isConfidenceUpper;
          const updatable = isInputWithData && (isCurrentEmptyData || isConfidenceMatch) && !isProtectedCreatedBy;
          if (isInputDifferentFromCurrent && (isUpsertSynchro || updatable)) {
            inputs.push({ key: inputField, value: [patchInputData] });
          }
        }
      } else {
        logApp.info('Discarding outdated attribute update mutation', { key: inputField });
      }
    }
  }
  return inputs;
};

export const generateInputsForUpsert = async (context, user, resolvedElement, type, updatePatch, confidenceForUpsert, validEnterpriseEdition) => {
  const inputs = []; // All inputs impacted by modifications (+inner)
  // if file(s) in updatePatch, we need to upload them and update x_opencti_files
  // Files follow the same confidence-based conflict resolution as other fields
  const fileInputs = await generateFileInputsForUpsert(context, user, resolvedElement, updatePatch, confidenceForUpsert);
  pushAll(inputs, fileInputs);
  // -- Upsert attributes
  const attributesInputs = generateAttributesInputsForUpsert(context, user, resolvedElement, type, updatePatch, confidenceForUpsert);
  pushAll(inputs, attributesInputs);
  // -- Upsert refs
  const refsInputs = generateRefsInputsForUpsert(context, user, resolvedElement, type, updatePatch, confidenceForUpsert, validEnterpriseEdition);
  pushAll(inputs, refsInputs);
  // -- merge inputs with upsertOperations
  if (updatePatch.upsertOperations?.length > 0 && !isBypassUser(user)) {
    throw FunctionalError('User has insufficient rights to use upsertOperations', { user_id: user.id, element_id: resolvedElement.id });
  }
  return mergeUpsertInputs(resolvedElement, updatePatch, inputs, updatePatch.upsertOperations);
};

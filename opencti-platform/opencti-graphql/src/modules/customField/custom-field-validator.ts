import * as R from 'ramda';
import { GRAPHQL_MAX_INT, GRAPHQL_MIN_INT } from 'graphql';
import { GraphQLDateTime } from 'graphql-scalars';
import { type BasicStoreEntityCustomFieldDefinition, CUSTOM_FIELD_NOW_TOKEN, type CustomFieldValue } from './custom-field-types';
import { FunctionalError } from '../../config/errors';
import { getCustomFieldDefinitionByNameOrAlias, getCustomFieldDefinitionsForEntityType, getCustomFieldSettingForEntityType, getCustomFieldValueField } from './custom-field-cache';
import type { AuthContext, AuthUser } from '../../types/user';
import { type CustomFieldValueAddInput, type EditInput, EditOperation } from '../../generated/graphql';
import { logApp } from '../../config/conf';
import { customFieldValues } from '../../schema/attribute-definition';
import { now } from '../../utils/format';
import { isValueHeld, type SingleValueType } from '../../utils/single-value';
import { isUserHasCapability, KNOWLEDGE_KNUPDATE_KNBYPASSFIELDS } from '../../utils/access';

// Custom field values are typed `[Any]` in the API, so dates don't go through the GraphQL DateTime scalar.
// Apply the same rule as standard date attributes: RFC 3339 date-time only, normalized to ISO UTC.
export const normalizeCustomFieldDate = (value: unknown): string | undefined => {
  try {
    return (GraphQLDateTime.parseValue(value) as Date).toISOString();
  } catch {
    return undefined;
  }
};

// int_value is a GraphQL Int (and an Elasticsearch integer): a 32-bit signed integer
const isCustomFieldInteger = (value: unknown): value is number => Number.isInteger(value)
  && (value as number) >= GRAPHQL_MIN_INT && (value as number) <= GRAPHQL_MAX_INT;
// float_value is an Elasticsearch double, the JavaScript number: any finite number is stored as is
const isCustomFieldDecimal = (value: unknown): value is number => typeof value === 'number' && Number.isFinite(value);

// Normalize stored-format entries (edit path). Clients may send every value key with the unset ones as null
// (e.g. entries read back from the API): they are dropped, so that the stored entries and the history
// comparison only depend on the actual value. Invalid dates are left as is for validation to reject.
export const normalizeCustomFieldValues = (values: CustomFieldValue[]): CustomFieldValue[] => values.map((value) => {
  const entry = Object.fromEntries(Object.entries(value).filter(([, v]) => v !== null && v !== undefined)) as CustomFieldValue;
  if (entry.date_value === undefined) {
    return entry;
  }
  const normalizedDate = normalizeCustomFieldDate(entry.date_value);
  return normalizedDate ? { ...entry, date_value: normalizedDate } : entry;
});

const SINGLE_VALUE_FIELDS = ['int_value', 'float_value', 'string_value', 'boolean_value', 'date_value', 'select_value'] as const;
const SINGLE_VALUE_FIELD_TYPES: Record<string, SingleValueType> = { int_value: 'numeric', float_value: 'numeric', date_value: 'date', boolean_value: 'boolean' };
const getRemovedSingleValueField = (entry?: CustomFieldValue) => SINGLE_VALUE_FIELDS
  .find((field) => entry?.[field] !== undefined && entry?.[field] !== null);

// A remove entry carrying the value of a single-value field only clears the field if it holds that value
export const isCustomFieldValueKeptByRemove = (removed: CustomFieldValue, current?: CustomFieldValue) => {
  const field = getRemovedSingleValueField(removed);
  if (!field || !current) return false;
  return !isValueHeld(SINGLE_VALUE_FIELD_TYPES[field] ?? 'string', current[field], removed[field]);
};

// A remove entry carrying select_values only removes these options of the multi_select,
// one carrying the value of a single-value field only clears it if it holds that value: both depend on the current values
export const isCustomFieldPartialRemove = (input: EditInput) => input.operation === EditOperation.Remove
  && (input.value ?? []).some((v: CustomFieldValue) => (Array.isArray(v?.select_values) && v.select_values.length > 0)
    || getRemovedSingleValueField(v) !== undefined);

// Several custom field values inputs of a single edit (e.g. a background task replacing multi_select options
// with a remove then an add) are applied in order on the current values, the result is a single replace.
// add sets the field (multi_select options united), remove clears it (or removes the given options, or clears it only if it holds the given value), replace sets all.
export const foldCustomFieldValuesInputs = (currentValues: CustomFieldValue[], inputs: EditInput[]): CustomFieldValue[] => {
  let values = currentValues;
  for (let i = 0; i < inputs.length; i += 1) {
    const { operation, value } = inputs[i];
    const entries: CustomFieldValue[] = value ?? [];
    if (operation === EditOperation.Add) {
      const entryFieldIds = entries.map((e) => e.field_id);
      const previousValues = values;
      const addedValues = entries.map((entry) => {
        const existing = previousValues.find((v) => v.field_id === entry.field_id);
        return Array.isArray(existing?.select_values) && Array.isArray(entry.select_values)
          ? { ...entry, select_values: R.uniq([...existing.select_values, ...entry.select_values]) }
          : entry;
      });
      values = [...previousValues.filter((v) => !entryFieldIds.includes(v.field_id)), ...addedValues];
    } else if (operation === EditOperation.Remove) {
      values = values.flatMap((current) => {
        const removed = entries.find((e) => e.field_id === current.field_id);
        if (!removed || isCustomFieldValueKeptByRemove(removed, current)) return [current];
        if (Array.isArray(removed.select_values) && removed.select_values.length > 0 && Array.isArray(current.select_values)) {
          const remaining = current.select_values.filter((option) => !removed.select_values?.includes(option));
          return remaining.length > 0 ? [{ ...current, select_values: remaining }] : [];
        }
        return [];
      });
    } else {
      values = entries;
    }
  }
  return values;
};

// Merge of entities: each custom field is merged as the standard attribute it stands for. A single value
// custom field keeps the target value, or else takes the value of the first source having one. A multi_select
// custom field gets the union of the selected options. The result holds a single entry per custom field.
export const mergeCustomFieldValues = (targetValues: CustomFieldValue[] | undefined, sourcesValues: (CustomFieldValue[] | undefined)[]): CustomFieldValue[] => {
  const mergedByFieldId = new Map<string, CustomFieldValue>();
  [targetValues, ...sourcesValues].forEach((values) => {
    (values ?? []).forEach((value) => {
      const existing = mergedByFieldId.get(value.field_id);
      if (!existing) {
        mergedByFieldId.set(value.field_id, value);
      } else if (Array.isArray(existing.select_values) && Array.isArray(value.select_values)) {
        mergedByFieldId.set(value.field_id, { ...existing, select_values: R.uniq([...existing.select_values, ...value.select_values]) });
      }
    });
  });
  return Array.from(mergedByFieldId.values());
};

// Edit path (stored format): the technical name is unique and immutable, so the server derives field_id
// from field_name (or an alias) instead of trusting the client. A missing field_id is filled, an inconsistent
// one is rejected, and an alias is replaced by the technical name. Unknown names are left for validation.
export const resolveCustomFieldValuesIdentity = async (
  context: AuthContext,
  user: AuthUser,
  values: CustomFieldValue[],
  entityType: string,
): Promise<CustomFieldValue[]> => {
  const definitions = await getCustomFieldDefinitionsForEntityType(context, user, entityType);
  return values.map((value) => {
    const definition = value.field_name
      ? definitions.find((d) => d.name === value.field_name || d.aliases?.some((a) => a === value.field_name))
      : definitions.find((d) => d.id === value.field_id);
    if (!definition) {
      // A name/id pair whose name does not resolve must not act on the id (e.g. remove by id)
      if (value.field_id && value.field_name) {
        throw FunctionalError('Custom field name not found for this entity type', { field_id: value.field_id, field_name: value.field_name });
      }
      return value;
    }
    if (value.field_id && value.field_name && value.field_id !== definition.id) {
      throw FunctionalError('Custom field id does not match its name', { field_id: value.field_id, field_name: value.field_name });
    }
    return { ...value, field_id: definition.id, field_name: definition.name };
  });
};

const verifyAddInputValueType = (
  customFieldValueAddInputValue: any[],
  customFieldDefinition: BasicStoreEntityCustomFieldDefinition,
): boolean => {
  // Verify that the value type matches the definition
  // If not, drop
  switch (customFieldDefinition.field_type) {
    case 'integer':
      // A decimal or out of range number (e.g. a connector score) is dropped like any mistyped value,
      // instead of reaching validateIntegerField and failing the whole entity.
      if (customFieldValueAddInputValue.length != 1 || !isCustomFieldInteger(customFieldValueAddInputValue[0])) {
        logApp.warn('Invalid value type for integer custom field', { field_name: customFieldDefinition.label });
        return false;
      }
      break;
    case 'decimal':
      if (customFieldValueAddInputValue.length != 1 || !isCustomFieldDecimal(customFieldValueAddInputValue[0])) {
        logApp.warn('Invalid value type for decimal custom field', { field_name: customFieldDefinition.label });
        return false;
      }
      break;
    case 'string':
    case 'markdown':
      if (customFieldValueAddInputValue.length != 1 || typeof customFieldValueAddInputValue[0] !== 'string') {
        logApp.warn('Invalid value type for string/markdown custom field', { field_name: customFieldDefinition.label });
        return false;
      }
      break;
    case 'boolean':
      if (customFieldValueAddInputValue.length != 1 || typeof customFieldValueAddInputValue[0] !== 'boolean') {
        logApp.warn('Invalid value type for boolean custom field', { field_name: customFieldDefinition.label });
        return false;
      }
      break;
    case 'date':
      if (customFieldValueAddInputValue.length != 1 || normalizeCustomFieldDate(customFieldValueAddInputValue[0]) === undefined) {
        logApp.warn('Invalid value type for date custom field', { field_name: customFieldDefinition.label });
        return false;
      }
      break;
    case 'select':
      if (customFieldValueAddInputValue.length != 1 || typeof customFieldValueAddInputValue[0] !== 'string') {
        logApp.warn('Invalid value type for select custom field', { field_name: customFieldDefinition.label });
        return false;
      }
      break;
    case 'multi_select':
      if (!customFieldValueAddInputValue.every((v) => typeof v === 'string')) {
        logApp.warn('Invalid value type for multi_select custom field', { field_name: customFieldDefinition.label });
        return false;
      }
      break;
    default:
      throw FunctionalError('Unknown custom field type', { field_type: customFieldDefinition.field_type, field_name: customFieldDefinition.label });
  }
  return true;
};

export const extractCustomFieldValueFromAddInputValue = (
  customFieldValueAddInputValue: any[],
  customFieldDefinition: BasicStoreEntityCustomFieldDefinition,
) => {
  // Check if input value is properly typed, ignore input if not
  const isCustomFieldValueProperlyTyped = verifyAddInputValueType(customFieldValueAddInputValue, customFieldDefinition);
  if (!isCustomFieldValueProperlyTyped) {
    return undefined;
  }
  // Transform the input into a CustomFieldValue object
  const customFieldValue: CustomFieldValue = {
    field_id: customFieldDefinition.id,
    field_name: customFieldDefinition.name,
  };
  switch (customFieldDefinition.field_type) {
    case 'integer':
      customFieldValue.int_value = customFieldValueAddInputValue[0] as number;
      break;
    case 'decimal':
      customFieldValue.float_value = customFieldValueAddInputValue[0] as number;
      break;
    case 'string':
    case 'markdown':
      customFieldValue.string_value = customFieldValueAddInputValue[0] as string;
      break;
    case 'boolean':
      customFieldValue.boolean_value = customFieldValueAddInputValue[0] as boolean;
      break;
    case 'date':
      customFieldValue.date_value = normalizeCustomFieldDate(customFieldValueAddInputValue[0]);
      break;
    case 'select':
      customFieldValue.select_value = customFieldValueAddInputValue[0] as string;
      break;
    case 'multi_select':
      customFieldValue.select_values = customFieldValueAddInputValue as string[];
      break;
  }
  return customFieldValue;
};

// Transform a customFieldValueAddInput coming from the API into a backend formatted CustomValue, ready to be indexed
export const transformCustomFieldValueAddInput = async (
  context: AuthContext,
  user: AuthUser,
  customFieldValueAddInput: CustomFieldValueAddInput[],
  entityType: string,
): Promise<CustomFieldValue[]> => {
  const customFieldDefinitionsForEntity = await getCustomFieldDefinitionsForEntityType(context, user, entityType);
  const resultCustomFieldValues: CustomFieldValue[] = [];
  const inputNameByFieldId = new Map<string, string>();
  for (let i = 0; i < customFieldValueAddInput.length; i++) {
    const currentCustomField = customFieldValueAddInput[i];
    const customFieldDefinition = customFieldDefinitionsForEntity
      .find((d) => d.name === currentCustomField.field_name
        || d.aliases?.some((a) => a === currentCustomField.field_name));
    // Drop custom field add input not in configured custom fields of the entity type
    if (customFieldDefinition) {
      const inputNameOfSameField = inputNameByFieldId.get(customFieldDefinition.id);
      if (inputNameOfSameField !== undefined && inputNameOfSameField !== currentCustomField.field_name) {
        continue;
      }
      const customFieldValue = extractCustomFieldValueFromAddInputValue(currentCustomField.value, customFieldDefinition);
      if (customFieldValue) {
        resultCustomFieldValues.push(customFieldValue);
        inputNameByFieldId.set(customFieldDefinition.id, currentCustomField.field_name);
      }
    }
  }
  return resultCustomFieldValues;
};

// Parse a default value of the entity type settings into a custom field value, undefined when it is invalid
const parseCustomFieldDefaultValue = (
  customFieldDefinition: BasicStoreEntityCustomFieldDefinition,
  defaultValue: string,
): CustomFieldValue | undefined => {
  const customFieldDefaultValue = { field_id: customFieldDefinition.id, field_name: customFieldDefinition.name };
  switch (customFieldDefinition.field_type) {
    case 'integer': {
      // Number() never truncates (unlike parseInt): an invalid integer default is ignored rather than stored
      const trimmedDefault = defaultValue.trim();
      const intValue = trimmedDefault === '' ? Number.NaN : Number(trimmedDefault);
      return isCustomFieldInteger(intValue) ? { ...customFieldDefaultValue, int_value: intValue } : undefined;
    }
    case 'decimal': {
      const trimmedDefault = defaultValue.trim();
      const floatValue = trimmedDefault === '' ? Number.NaN : Number(trimmedDefault);
      return isCustomFieldDecimal(floatValue) ? { ...customFieldDefaultValue, float_value: floatValue } : undefined;
    }
    case 'markdown':
    case 'string':
      return { ...customFieldDefaultValue, string_value: defaultValue };
    case 'select':
      return { ...customFieldDefaultValue, select_value: defaultValue };
    case 'date': {
      // @now is resolved when the value is filled; an invalid default is ignored rather than failing indexing
      const dateValue = defaultValue === CUSTOM_FIELD_NOW_TOKEN ? now() : normalizeCustomFieldDate(defaultValue);
      return dateValue ? { ...customFieldDefaultValue, date_value: dateValue } : undefined;
    }
    case 'multi_select':
      return { ...customFieldDefaultValue, select_values: [defaultValue] };
    case 'boolean':
      return { ...customFieldDefaultValue, boolean_value: defaultValue.toLowerCase() === 'true' };
    default:
      throw FunctionalError('Unknown custom field type', { field_type: customFieldDefinition.field_type });
  }
};

export const getCustomFieldDefaultValueFromEntitySettings = (
  customFieldDefinition: BasicStoreEntityCustomFieldDefinition,
  entityType: string,
) => {
  const defaultValue = getCustomFieldSettingForEntityType(customFieldDefinition, entityType)?.default_value;
  return defaultValue ? parseCustomFieldDefaultValue(customFieldDefinition, defaultValue) : undefined;
};

// A default value is checked when it is set, as the default values of the standard attributes: an invalid one
// would be ignored, or fail the creation, of every new entity of the type without the admin knowing.
export const validateCustomFieldDefaultValue = (
  customFieldDefinition: BasicStoreEntityCustomFieldDefinition,
  defaultValue: string | null | undefined,
) => {
  if (!defaultValue) {
    return;
  }
  const value = parseCustomFieldDefaultValue(customFieldDefinition, defaultValue);
  if (!value) {
    throw FunctionalError('Invalid default value for the custom field', {
      field_name: customFieldDefinition.name,
      field_type: customFieldDefinition.field_type,
      default_value: defaultValue,
    });
  }
  validateSingleCustomFieldValue(value, customFieldDefinition);
};

export const fillCustomFieldsDefaultValues = async (
  context: AuthContext,
  user: AuthUser,
  recordInput: Record<string, any>,
  entityType: string,
) => {
  const customFieldDefinitionsForEntity = await getCustomFieldDefinitionsForEntityType(context, user, entityType);
  const currentCustomFields = recordInput.custom_field_values ?? [];
  for (let i = 0; i < customFieldDefinitionsForEntity.length; i++) {
    const customFieldDefinition = customFieldDefinitionsForEntity[i];
    const customFieldEntitySettings = getCustomFieldSettingForEntityType(customFieldDefinition, entityType);
    if (customFieldEntitySettings
      && !currentCustomFields.some((cfv: any) => cfv.field_id === customFieldDefinition.id)
    ) {
      const defaultValue = getCustomFieldDefaultValueFromEntitySettings(customFieldDefinition, entityType);
      if (defaultValue) {
        currentCustomFields.push(defaultValue);
      }
    }
  }
  // If no default value was added and we didn't have any custom field values before, keep it undefined
  if (currentCustomFields.length > 0 || recordInput.custom_field_values) {
    return currentCustomFields;
  } else {
    return undefined;
  }
};
export const extractStringifiedCustomFieldValueFromStoreEntity = async (
  context: AuthContext,
  user: AuthUser,
  element: Record<string, any>,
  customFieldName: string,
): Promise<string | undefined> => {
  const customFieldDefinition = await getCustomFieldDefinitionByNameOrAlias(context, user, customFieldName);
  if (!customFieldDefinition) return undefined;
  const customFieldValueInElement = element[customFieldValues.name]?.find((cfv: any) => cfv.field_name === customFieldDefinition.name);
  if (!customFieldValueInElement) return undefined;
  const valueField = getCustomFieldValueField(customFieldDefinition.field_type);
  const rawValue = customFieldValueInElement[valueField];
  if (rawValue === undefined || rawValue === null) return undefined;
  return Array.isArray(rawValue) ? rawValue.join(',') : String(rawValue);
};
/**
 * Validates an array of custom field values against the definitions for a given entity type.
 * Throws FunctionalError if any validation fails.
 * checkMandatory: false skips the mandatory check (users allowed to bypass mandatory fields).
 */
export const validateCustomFieldValues = async (
  context: AuthContext,
  user: AuthUser,
  customFieldValues: CustomFieldValue[],
  entityType: string,
  opts: { checkMandatory?: boolean } = {},
): Promise<void> => {
  const values = customFieldValues ?? [];
  const definitions = await getCustomFieldDefinitionsForEntityType(context, user, entityType);
  // No custom fields configured for this entity type
  if (definitions.length === 0) {
    if (values.length > 0) {
      throw FunctionalError('No custom field definitions found for entity type', { entityType });
    }
    return;
  }

  if (values.length > 0) {
    // Check for duplicate field_name entries
    const fieldNames = values.map((v) => v.field_name);
    const uniqueFieldNames = new Set(fieldNames);
    if (fieldNames.length !== uniqueFieldNames.size) {
      throw FunctionalError('Duplicate custom field entries found in customFieldValues', { duplicates: fieldNames.filter((n, i) => fieldNames.indexOf(n) !== i) });
    }

    // Validate each value against its definition
    for (const value of values) {
      const definition = definitions.find((d) => d.name === value.field_name);
      if (!definition) {
        throw FunctionalError('Custom field definition not found for this entity type', { field_name: value.field_name, entityType });
      }
      validateSingleCustomFieldValue(value, definition);
    }
  }

  // Check mandatory fields are present.
  // Runs even when no values are provided, so an omitted mandatory field is rejected.
  if (opts.checkMandatory !== false) {
    const mandatoryDefs = definitions.filter((d) => getCustomFieldSettingForEntityType(d, entityType)?.mandatory);
    for (const def of mandatoryDefs) {
      const valueEntry = values.find((v) => v.field_name === def.name);
      if (!valueEntry) {
        throw FunctionalError('Mandatory custom field is missing', { field_name: def.name, label: def.label });
      }
    }
  }
};

// When validating a replace, check consistency of the new values coming in
// When validating a remove, check that removed value wasn't mandatory
// When validating an add, check consistency of the add and verify that current entity doesn't already contain added field
export const validateCustomFieldValuesEditInput = async (
  context: AuthContext,
  user: AuthUser,
  customFieldValuesEditInput: EditInput,
  currentEntity: Record<string, any>,
): Promise<void> => {
  const customFieldsDefinitionForEntityType = await getCustomFieldDefinitionsForEntityType(context, user, currentEntity.entity_type);
  const inputValues = customFieldValuesEditInput.value ?? [];
  // Same bypass as mandatory standard attributes; type and range checks still apply
  const checkMandatory = !isUserHasCapability(user, KNOWLEDGE_KNUPDATE_KNBYPASSFIELDS);
  if (!customFieldValuesEditInput.operation || customFieldValuesEditInput.operation === EditOperation.Replace) {
    await validateCustomFieldValues(context, user, inputValues, currentEntity.entity_type, { checkMandatory });
  } else if (customFieldValuesEditInput.operation === EditOperation.Remove && checkMandatory) {
    for (let i = 0; i < inputValues.length; i++) {
      const inputValue = inputValues[i];
      if (inputValue.field_id && currentEntity.custom_field_values && currentEntity.custom_field_values.some((cf: any) => cf.field_id === inputValue.field_id)) {
        const customFieldDefinition = customFieldsDefinitionForEntityType.find((cfd) => cfd.id === inputValue.field_id);
        const customFieldEntityTypeDefinition = getCustomFieldSettingForEntityType(customFieldDefinition, currentEntity.entity_type);
        if (customFieldEntityTypeDefinition && customFieldEntityTypeDefinition.mandatory) {
          throw FunctionalError('Cannot remove mandatory custom field value', { field: customFieldDefinition?.name });
        }
      }
    }
  } else if (customFieldValuesEditInput.operation === EditOperation.Add) {
    const currentValues: CustomFieldValue[] = currentEntity.custom_field_values ?? [];
    const incomingFieldIds = inputValues.filter((v: CustomFieldValue) => v.field_id !== undefined).map((v: CustomFieldValue) => v.field_id);
    const preservedValues = currentValues.filter((v) => !incomingFieldIds.includes(v.field_id));
    const mergedInputValues = inputValues.map((incoming: CustomFieldValue) => {
      const existing = currentValues.find((v) => v.field_id === incoming.field_id);
      if (existing && Array.isArray(existing.select_values) && Array.isArray(incoming.select_values)) {
        return { ...incoming, select_values: R.uniq([...existing.select_values, ...incoming.select_values]) };
      }
      return incoming;
    });
    const fullCustomFieldValues = [...preservedValues, ...mergedInputValues];
    await validateCustomFieldValues(context, user, fullCustomFieldValues, currentEntity.entity_type, { checkMandatory });
  }
};

/**
 * Validates a single custom field value against its definition.
 */
const validateSingleCustomFieldValue = (
  value: CustomFieldValue,
  definition: BasicStoreEntityCustomFieldDefinition,
): void => {
  const { field_type } = definition;

  switch (field_type) {
    case 'integer':
      validateIntegerField(value, definition);
      break;
    case 'decimal':
      validateDecimalField(value);
      break;
    case 'string':
    case 'markdown':
      validateStringField(value, definition);
      break;
    case 'boolean':
      validateBooleanField(value);
      break;
    case 'date':
      validateDateField(value);
      break;
    case 'select':
      validateSelectField(value, definition);
      break;
    case 'multi_select':
      validateMultiSelectField(value, definition);
      break;
    default:
      throw FunctionalError('Unknown custom field type', { field_type, field_name: value.field_name });
  }
};

const validateIntegerField = (value: CustomFieldValue, definition: BasicStoreEntityCustomFieldDefinition): void => {
  if (value.int_value === undefined || value.int_value === null) {
    throw FunctionalError('int_value is required for integer type custom field', { field_name: value.field_name });
  }
  if (!Number.isInteger(value.int_value)) {
    throw FunctionalError('int_value must be an integer', { field_name: value.field_name, value: value.int_value });
  }
  if (!isCustomFieldInteger(value.int_value)) {
    throw FunctionalError('int_value must be a 32-bit integer', { field_name: value.field_name, value: value.int_value, min: GRAPHQL_MIN_INT, max: GRAPHQL_MAX_INT });
  }
  if (definition.min_value != null && value.int_value < definition.min_value) {
    throw FunctionalError('int_value is below minimum', { field_name: value.field_name, value: value.int_value, min: definition.min_value });
  }
  if (definition.max_value != null && value.int_value > definition.max_value) {
    throw FunctionalError('int_value is above maximum', { field_name: value.field_name, value: value.int_value, max: definition.max_value });
  }
};

// No min / max bounds for a decimal, as for the EPSS score of the vulnerabilities
const validateDecimalField = (value: CustomFieldValue): void => {
  if (value.float_value === undefined || value.float_value === null) {
    throw FunctionalError('float_value is required for decimal type custom field', { field_name: value.field_name });
  }
  if (!isCustomFieldDecimal(value.float_value)) {
    throw FunctionalError('float_value must be a finite number', { field_name: value.field_name, value: value.float_value });
  }
};

const validateStringField = (value: CustomFieldValue, _definition: BasicStoreEntityCustomFieldDefinition): void => {
  if (value.string_value === undefined || value.string_value === null) {
    throw FunctionalError('string_value is required for string type custom field', { field_name: value.field_name });
  }
  if (typeof value.string_value !== 'string') {
    throw FunctionalError('string_value must be a string', { field_name: value.field_name });
  }
  // Check multiple cardinality: string_value is single for now
  // Multi-value strings can be comma-separated or use a different mechanism in the future
};

const validateBooleanField = (value: CustomFieldValue): void => {
  if (value.boolean_value === undefined || value.boolean_value === null) {
    throw FunctionalError('boolean_value is required for boolean type custom field', { field_name: value.field_name });
  }
  if (typeof value.boolean_value !== 'boolean') {
    throw FunctionalError('boolean_value must be a boolean', { field_name: value.field_name });
  }
};

const validateDateField = (value: CustomFieldValue): void => {
  if (value.date_value === undefined || value.date_value === null) {
    throw FunctionalError('date_value is required for date type custom field', { field_name: value.field_name });
  }
  // Validate ISO date format (same rule as standard date attributes)
  if (normalizeCustomFieldDate(value.date_value) === undefined) {
    throw FunctionalError('date_value must be a valid ISO date string', { field_name: value.field_name, value: value.date_value });
  }
};

const validateSelectField = (value: CustomFieldValue, definition: BasicStoreEntityCustomFieldDefinition): void => {
  if (value.select_value === undefined || value.select_value === null) {
    throw FunctionalError('select_value is required for select type custom field', { field_name: value.field_name });
  }
  if (!definition.select_options || definition.select_options.length === 0) {
    throw FunctionalError('No select_options configured for this custom field', { field_name: value.field_name });
  }
  if (!definition.select_options.includes(value.select_value)) {
    throw FunctionalError('select_value is not in the allowed options', {
      field_name: value.field_name,
      value: value.select_value,
      allowed: definition.select_options,
    });
  }
};

const validateMultiSelectField = (value: CustomFieldValue, definition: BasicStoreEntityCustomFieldDefinition): void => {
  if (value.select_values === undefined || value.select_values === null) {
    throw FunctionalError('select_values is required for multi_select type custom field', { field_name: value.field_name });
  }
  if (!Array.isArray(value.select_values)) {
    throw FunctionalError('select_values must be an array', { field_name: value.field_name });
  }
  if (!definition.select_options || definition.select_options.length === 0) {
    throw FunctionalError('No select_options configured for this custom field', { field_name: value.field_name });
  }
  const invalidValues = value.select_values.filter((v) => !definition.select_options?.includes(v));
  if (invalidValues.length > 0) {
    throw FunctionalError('select_values contains values that are not in the allowed options', {
      field_name: value.field_name,
      value: invalidValues,
      allowed: definition.select_options,
    });
  }
};

import * as R from 'ramda';
import Ajv from 'ajv';
import { ATTR_DB_NAMESPACE, ATTR_DB_OPERATION_NAME, SEMATTRS_DB_NAME, SEMATTRS_DB_OPERATION } from '@opentelemetry/semantic-conventions';
import { schemaAttributesDefinition } from './schema-attributes';
import { UnsupportedError, ValidationError } from '../config/errors';
import type { AttributeConfiguration, BasicStoreEntityEntitySetting } from '../modules/entitySetting/entitySetting-types';
import { isEmptyField, isNotEmptyField } from '../database/utils';
import { getEntityValidatorCreation, getEntityValidatorUpdate } from './validator-register';
import type { AuthContext, AuthUser } from '../types/user';
import { getAttributesConfiguration } from '../modules/entitySetting/entitySetting-utils';
import { externalReferences } from './stixRefRelationship';
import { telemetry } from '../config/tracing';
import type { AttributeDefinition } from './attribute-definition';
import type { EditInput } from '../generated/graphql';
import { EditOperation } from '../generated/graphql';
import { utcDate } from '../utils/format';
import { schemaRelationsRefDefinition } from './schema-relationsRef';
import { extendedErrors } from '../config/conf';
import { isUserHasCapability, KNOWLEDGE_KNUPDATE_KNBYPASSFIELDS, KNOWLEDGE_KNUPDATE_KNBYPASSREFERENCE } from '../utils/access';
import { ENTITY_TYPE_KILL_CHAIN_PHASE } from './stixMetaObject';

const ajv = new Ajv();

// Observed data counters are consolidated by accumulation or max on upsert, a negative value would break their semantics
const NON_NEGATIVE_COUNTER_ATTRIBUTES = ['number_seen', 'max_distinct_count'];

// -- VALIDATE ATTRIBUTE AVAILABILITY AND FORMAT --
export const validateAndFormatSchemaAttribute = (
  attributeName: string,
  attributeDefinition: AttributeDefinition | undefined,
  editInput: EditInput,
) => {
  // Basic validation
  if (!attributeDefinition || isEmptyField(editInput.value)) {
    return;
  }
  const isPatchObject = attributeDefinition.type === 'object' && !!editInput.object_path;
  if (!isPatchObject && !attributeDefinition.multiple && editInput.value.length > 1) {
    // with a patch object, the value matches something inside the object and not the object itself
    // so we cannot check directly the multiplicity as it concerns an internal mapping
    // let's assume it's OK, and validateDataBeforeIndexing would check it.
    throw ValidationError('Attribute cannot be multiple', attributeName, extendedErrors({ input: editInput }));
  }
  // Data validation
  if (attributeDefinition.type === 'string') {
    const values = [];
    for (let index = 0; index < editInput.value.length; index += 1) {
      const value = editInput.value[index];
      if (value && !R.is(String, value)) {
        throw ValidationError('Attribute must be a string', attributeName, extendedErrors({ input: editInput }));
      } else {
        values.push(value ? value.trim() : value);
      }
    }
    // This is reference change to trim the input and prevent unuseful stream events
    // TODO Find a better way to rework the data

    editInput.value = values;
    // Special validation for json
    if (attributeDefinition.format === 'json' && attributeDefinition.schemaDef) {
      const validate = ajv.compile(attributeDefinition.schemaDef);
      const jsonValue = R.head(editInput.value); // json cannot be multiple
      const valid = validate(JSON.parse(jsonValue as string));
      if (!valid) {
        throw ValidationError('The JSON schema is not valid', attributeName, { errors: validate.errors });
      }
    }
  }
  if (attributeDefinition.type === 'boolean') {
    editInput.value.forEach((value) => {
      if (value && !R.is(Boolean, value) && !R.is(String, value)) {
        throw ValidationError('Attribute must be a boolean/string', attributeName, extendedErrors({ input: editInput }));
      }
    });
  }
  if (attributeDefinition.type === 'date') {
    // Test date value (Accept only ISO date string)
    editInput.value.forEach((value) => {
      if (value && !R.is(String, value) && !utcDate(value).isValid()) {
        throw ValidationError('Attribute must be a boolean/string', attributeName, extendedErrors({ input: editInput }));
      }
    });
  }
  if (attributeDefinition.type === 'numeric') {
    // Test numeric value (Accept string)
    editInput.value.forEach((value) => {
      if (value === null || value === undefined || value === '') {
        return;
      }

      const parsedValue = Number(value);
      if (Number.isNaN(parsedValue)) {
        throw ValidationError('Attribute must be a numeric/string', attributeName, extendedErrors({ input: editInput }));
      }

      if (attributeName === 'x_opencti_score' && (!Number.isInteger(parsedValue) || parsedValue < 0 || parsedValue > 100)) {
        throw ValidationError('The score should be an integer between 0 and 100', attributeName, extendedErrors({ input: editInput }));
      }

      if (NON_NEGATIVE_COUNTER_ATTRIBUTES.includes(attributeName) && (!Number.isInteger(parsedValue) || parsedValue < 0)) {
        throw ValidationError('The counter should be a non-negative integer', attributeName, extendedErrors({ input: editInput }));
      }
    });
  }
};

const validateFormatSchemaAttributes = async (context: AuthContext, user: AuthUser, instanceType: string, editInputs: EditInput[]) => {
  const validateFormatSchemaAttributesFn = async () => {
    const availableAttributes = schemaAttributesDefinition.getAttributes(instanceType);
    if (R.isEmpty(editInputs) || !Array.isArray(editInputs)) {
      throw UnsupportedError('Cannot validate an empty or invalid input', { ...extendedErrors({ input: editInputs }) });
    }
    editInputs.forEach((editInput) => {
      const attributeDefinition = availableAttributes.get(editInput.key);
      validateAndFormatSchemaAttribute(editInput.key, attributeDefinition, editInput);
    });
  };
  return telemetry(context, user, 'SCHEMA ATTRIBUTES VALIDATION', {
    [ATTR_DB_NAMESPACE]: 'validation',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_NAME]: 'validation',
    [ATTR_DB_OPERATION_NAME]: 'schema_attributes',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_OPERATION]: 'schema_attributes',
  }, validateFormatSchemaAttributesFn);
};

// -- VALIDATE ATTRIBUTE MANDATORY --

// The key is present and its value (or one of its values) is filled
const isMandatoryValueFilled = (
  input: Record<string, unknown>,
  mandatoryKey: string,
  isFilled: (value: unknown) => boolean = (value) => isNotEmptyField(value),
) => {
  const value = input[mandatoryKey];
  return Array.isArray(value) ? value.some((v) => isFilled(v)) : isFilled(value);
};

// Strings are trimmed before indexing, so a value made only of spaces would be stored empty
const isNotBlankField = (value: unknown) => isNotEmptyField(typeof value === 'string' ? value.trim() : value);

// Types whose built-in mandatory attributes are checked at creation.
// It should cover every type in the end: a type is added once all its write paths are known to fill these attributes.
const SCHEMA_MANDATORY_ENFORCED_TYPES = [ENTITY_TYPE_KILL_CHAIN_PHASE];

// The attributes declared mandatory in the schema (mandatoryType 'external') must be given at creation.
// Unlike the mandatory attributes of the entity settings, no capability bypasses them: an element without them is invalid.
// The 'internal' ones are not checked here, the platform fills them after this validation.
export const validateSchemaMandatoryAttributesOnCreation = (instanceType: string, input: Record<string, unknown>) => {
  if (!SCHEMA_MANDATORY_ENFORCED_TYPES.includes(instanceType)) {
    return;
  }
  const attributes = schemaAttributesDefinition.getAttributes(instanceType);
  attributes.forEach((attribute) => {
    if (attribute.mandatoryType === 'external' && !isMandatoryValueFilled(input, attribute.name, isNotBlankField)) {
      throw ValidationError('This attribute is mandatory', attribute.name, { entity_type: instanceType });
    }
  });
};

// The names of the attributes the user must keep filled: none for a user allowed to bypass the mandatory attributes
export const getMandatoryAttributeNames = (user: AuthUser, entitySetting: BasicStoreEntityEntitySetting) => {
  if (isUserHasCapability(user, KNOWLEDGE_KNUPDATE_KNBYPASSFIELDS)) {
    return [];
  }
  return (getAttributesConfiguration(entitySetting) ?? []).filter((attr) => attr.mandatory).map((attr) => attr.name);
};

const validateMandatoryAttributes = (
  user: AuthUser,
  input: Record<string, unknown>,
  entitySetting: BasicStoreEntityEntitySetting,
  isCreation: boolean,
  validation: (inputKeys: string[], mandatoryKey: string) => boolean,
) => {
  const attributesConfiguration = getAttributesConfiguration(entitySetting);
  if (!attributesConfiguration) {
    return;
  }
  let mandatoryAttributes: AttributeConfiguration[] = [];
  if (!isUserHasCapability(user, KNOWLEDGE_KNUPDATE_KNBYPASSFIELDS)) {
    mandatoryAttributes = attributesConfiguration.filter((attr) => attr.mandatory);
  }
  // In creation if enforce reference is activated, user must provide a least 1 external references
  if (!isUserHasCapability(user, KNOWLEDGE_KNUPDATE_KNBYPASSREFERENCE) && isCreation && entitySetting.enforce_reference) {
    mandatoryAttributes.push({ name: externalReferences.name, mandatory: true });
  }
  const inputKeys = Object.keys(input);
  mandatoryAttributes.forEach((attr) => {
    if (!(validation(inputKeys, attr.name))) {
      throw ValidationError('This attribute is mandatory', attr.name);
    }
  });
};

const validateMandatoryAttributesOnCreation = async (
  context: AuthContext,
  user: AuthUser,
  input: Record<string, unknown>,
  entitySetting: BasicStoreEntityEntitySetting,
  opts: { bypassMandatoryAttributes?: boolean } = {},
) => {
  const validateMandatoryAttributesOnCreationFn = async () => {
    if (opts.bypassMandatoryAttributes === true) {
      return;
    }
    // Should have all the mandatory keys and the associated values not null
    const inputValidValue = (inputKeys: string[], mandatoryKey: string) => inputKeys.includes(mandatoryKey) && isMandatoryValueFilled(input, mandatoryKey);

    validateMandatoryAttributes(user, input, entitySetting, true, inputValidValue);
  };
  return telemetry(context, user, 'MANDATORY CREATION VALIDATION', {
    [ATTR_DB_NAMESPACE]: 'validation',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_NAME]: 'validation',
    [ATTR_DB_OPERATION_NAME]: 'mandatory',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_OPERATION]: 'mandatory',
  }, validateMandatoryAttributesOnCreationFn);
};
const validateMandatoryAttributesOnUpdate = async (
  context: AuthContext,
  user: AuthUser,
  input: Record<string, unknown>,
  entitySetting: BasicStoreEntityEntitySetting,
) => {
  const validateMandatoryAttributesOnUpdateFn = async () => {
    // If the mandatory key is present the associated value should be not null
    const inputValidValue = (inputKeys: string[], mandatoryKey: string) => (!inputKeys.includes(mandatoryKey)
      || (Array.isArray(input[mandatoryKey]) ? (input[mandatoryKey] as []).some((i: string) => isNotEmptyField(i)) : isNotEmptyField(input[mandatoryKey])));

    validateMandatoryAttributes(user, input, entitySetting, false, inputValidValue);
  };
  return telemetry(context, user, 'MANDATORY UPDATE VALIDATION', {
    [ATTR_DB_NAMESPACE]: 'validation',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_NAME]: 'validation',
    [ATTR_DB_OPERATION_NAME]: 'mandatory',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_OPERATION]: 'mandatory',
  }, validateMandatoryAttributesOnUpdateFn);
};
// A remove sends the values to remove, not the result: the mandatory attributes are checked on the values left once applied.
// Same rule as at creation, a mandatory attribute keeps at least one value.
export const validateMandatoryAttributesAfterRemove = (
  user: AuthUser,
  valuesAfterRemove: Record<string, unknown>,
  entitySetting: BasicStoreEntityEntitySetting,
) => {
  const isStillFilled = (inputKeys: string[], mandatoryKey: string) => !inputKeys.includes(mandatoryKey) || isMandatoryValueFilled(valuesAfterRemove, mandatoryKey);
  validateMandatoryAttributes(user, valuesAfterRemove, entitySetting, false, isStillFilled);
};

export const validateInputCreation = async (
  context: AuthContext,
  user: AuthUser,
  instanceType: string,
  input: Record<string, unknown>,
  entitySetting: BasicStoreEntityEntitySetting,
  opts: { bypassMandatoryAttributes?: boolean } = {},
) => {
  const validateInputCreationFn = async () => {
    // Generic validator
    const editInputs: EditInput[] = Object.entries(input)
      .map(([k, v]) => ({ operation: EditOperation.Replace, value: Array.isArray(v) ? v : [v], key: k }));
    await validateFormatSchemaAttributes(context, user, instanceType, editInputs);
    validateSchemaMandatoryAttributesOnCreation(instanceType, input);
    await validateMandatoryAttributesOnCreation(context, user, input, entitySetting, opts);
    // Functional validator
    const validator = getEntityValidatorCreation(instanceType);
    if (validator) {
      const validate = await validator(context, user, input);
      if (!validate) {
        throw UnsupportedError('The input is not valid', { input });
      }
    }
  };
  return telemetry(context, user, 'CREATION VALIDATION', {
    [ATTR_DB_NAMESPACE]: 'validation',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_NAME]: 'validation',
    [ATTR_DB_OPERATION_NAME]: 'creation',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_OPERATION]: 'creation',
  }, validateInputCreationFn);
};

export const validateUpdatableAttribute = (instanceType: string, input: Record<string, unknown>) => {
  const invalidKeys: string[] = [];
  Object.entries(input).forEach(([key]) => {
    const attribute = schemaAttributesDefinition.getAttribute(instanceType, key);
    const reference = schemaRelationsRefDefinition.getRelationRef(instanceType, key);
    const schemaAttribute = attribute || reference;
    if (!schemaAttribute || schemaAttribute.update === false) {
      invalidKeys.push(key);
    }
  });
  return invalidKeys;
};

export const validateInputUpdate = async (
  context: AuthContext,
  user: AuthUser,
  instanceType: string,
  initial: Record<string, unknown>,
  editInputs: EditInput[],
  entitySetting: BasicStoreEntityEntitySetting,
) => {
  const validateInputUpdateFn = async () => {
    if (R.isEmpty(editInputs) || !Array.isArray(editInputs)) {
      throw UnsupportedError('Cannot validate an empty or invalid input', { input: editInputs });
    }
    // Convert input to record
    const instanceFromInputs: Record<string, unknown> = {};
    editInputs.forEach((obj) => {
      instanceFromInputs[obj.key] = obj.value;
    });
    // Generic validator
    await validateFormatSchemaAttributes(context, user, instanceType, editInputs);
    await validateMandatoryAttributesOnUpdate(context, user, instanceFromInputs, entitySetting);
    const errors = validateUpdatableAttribute(instanceType, instanceFromInputs);
    if (errors.length > 0) {
      throw ValidationError('You cannot update incompatible attribute', errors.at(0));
    }
    // Functional validator
    const validator = getEntityValidatorUpdate(instanceType);
    if (validator) {
      const validate = await validator(context, user, instanceFromInputs, initial);
      if (!validate) {
        throw UnsupportedError('The input is not valid', { inputs: instanceFromInputs });
      }
    }
  };
  return telemetry(context, user, 'UPDATE VALIDATION', {
    [ATTR_DB_NAMESPACE]: 'validation',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_NAME]: 'validation',
    [ATTR_DB_OPERATION_NAME]: 'update',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_OPERATION]: 'update',
  }, validateInputUpdateFn);
};

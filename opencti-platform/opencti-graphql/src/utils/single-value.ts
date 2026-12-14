import * as R from 'ramda';
import { isEmptyField, isNotEmptyField } from '../database/utils';
import { utcDate } from './format';
import { isBooleanAttribute, isDateAttribute, isNumericAttribute, isObjectAttribute, schemaAttributesDefinition } from '../schema/schema-attributes';
import { type EditInput, EditOperation } from '../generated/graphql';

export type SingleValueType = 'date' | 'numeric' | 'boolean' | string;

export const toBoolean = (value: unknown) => value === true || String(value).toLowerCase() === 'true';

/**
 * Whether a single-value field holding `stored` holds the value `operand` of a remove, compared as the field type:
 * a date as a date, a number as a number, a boolean as a boolean (the string "true" included), anything else as is.
 */
export const isValueHeld = (type: SingleValueType, stored: unknown, operand: unknown) => {
  switch (type) {
    case 'date':
      return isNotEmptyField(operand) && utcDate(stored).isSame(utcDate(operand));
    case 'numeric':
      return isNotEmptyField(operand) && Number(operand) === Number(stored);
    case 'boolean':
      return toBoolean(operand) === toBoolean(stored);
    default:
      return R.equals(operand, stored);
  }
};

export const singleValueType = (key: string): SingleValueType => {
  if (isDateAttribute(key)) return 'date';
  if (isNumericAttribute(key)) return 'numeric';
  if (isBooleanAttribute(key)) return 'boolean';
  return 'other';
};

type SingleValueOperation = { operation?: string | null; value?: unknown[] | null };

/**
 * The value a single-value field holds once the operations are applied in order on its stored value, undefined if it is cleared.
 * A remove clears it without a value, or with a value it holds; an add or a replace sets it.
 */
export const foldSingleValueOperations = (type: SingleValueType, stored: unknown, operations: SingleValueOperation[]) => (
  operations.reduce<unknown>((current, { operation, value }) => {
    if (operation !== 'remove') return R.head(value ?? []);
    const removed = value ?? [];
    return removed.length === 0 || removed.some((v) => isValueHeld(type, current, v)) ? undefined : current;
  }, stored)
);

/** A registered attribute holding one value: references (labels, markings...) and dynamic keys are not schema attributes */
export const isRegisteredSingleValueAttribute = (entityType: string, key: string) => {
  const definition = schemaAttributesDefinition.getAttribute(entityType, key);
  return !!definition && !definition.multiple && !isObjectAttribute(key);
};

/** The registered single-value keys that resolveSingleValueInputs folds on their stored value: the ones with a remove or several inputs */
export const foldedSingleValueKeys = (entityType: string, inputs: EditInput[]): string[] => R.uniq(inputs.map(({ key }) => key))
  .filter((key) => isRegisteredSingleValueAttribute(entityType, key))
  .filter((key) => {
    const sameKey = inputs.filter((e) => e.key === key);
    return sameKey.length > 1 || sameKey.some((e) => e.operation === EditOperation.Remove);
  });

/**
 * The inputs of a patch with the inputs on each registered single-value attribute resolved against its stored value.
 * A remove, or several inputs on one key, are folded in order into one input, at the place of the first one:
 * none if the stored value is left as is, a remove without value if it is left empty (so that a mandatory attribute is checked), else a replace of the resulting value.
 * A boolean has no empty state: clearing it is a replace by false.
 * A lone add or replace and the other inputs are kept as is. Resolving the result again changes nothing.
 */
export const resolveSingleValueInputs = (instance: { entity_type: string }, inputs: EditInput[]): EditInput[] => {
  const foldedKeys = foldedSingleValueKeys(instance.entity_type, inputs);
  return inputs.flatMap((input, index) => {
    if (!foldedKeys.includes(input.key)) return [input];
    if (inputs.findIndex((e) => e.key === input.key) !== index) return [];
    const type = singleValueType(input.key);
    const stored: unknown = Reflect.get(instance, input.key);
    const folded = foldSingleValueOperations(type, stored, inputs.filter((e) => e.key === input.key));
    if (isEmptyField(folded)) {
      if (isEmptyField(stored)) return [];
      // a boolean has no empty state (it is stored as false): clearing it is setting false
      if (type === 'boolean') return isValueHeld(type, stored, false) ? [] : [{ key: input.key, operation: EditOperation.Replace, value: [false] }];
      return [{ key: input.key, operation: EditOperation.Remove, value: [] }];
    }
    return isNotEmptyField(stored) && isValueHeld(type, stored, folded) ? [] : [{ key: input.key, operation: EditOperation.Replace, value: [folded] }];
  });
};

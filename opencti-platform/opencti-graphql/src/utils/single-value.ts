import * as R from 'ramda';
import { isNotEmptyField } from '../database/utils';
import { utcDate } from './format';
import { isBooleanAttribute, isDateAttribute, isNumericAttribute } from '../schema/schema-attributes';

export type SingleValueType = 'date' | 'numeric' | 'boolean' | string;

const toBoolean = (value: unknown) => value === true || String(value).toLowerCase() === 'true';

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

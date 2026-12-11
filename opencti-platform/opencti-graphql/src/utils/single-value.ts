import * as R from 'ramda';
import { isNotEmptyField } from '../database/utils';
import { utcDate } from './format';

export type SingleValueType = 'date' | 'numeric' | 'boolean' | string;

/**
 * Whether a single-value field holding `stored` holds the value `operand` of a remove, compared as the field type:
 * a date as a date, a number as a number, a boolean as a boolean (the string "true" included), anything else as is.
 */
export const isValueHeld = (type: SingleValueType, stored: unknown, operand: unknown) => {
  switch (type) {
    case 'date':
      return isNotEmptyField(operand) && utcDate(stored as string).isSame(utcDate(operand as string));
    case 'numeric':
      return isNotEmptyField(operand) && Number(operand) === Number(stored);
    case 'boolean':
      return (operand === true || String(operand).toLowerCase() === 'true') === stored;
    default:
      return R.equals(operand, stored);
  }
};

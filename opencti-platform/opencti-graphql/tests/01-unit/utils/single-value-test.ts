import { describe, expect, it } from 'vitest';
import '../../../src/modules/index';
import { foldedSingleValueKeys, foldSingleValueOperations, isValueHeld, resolveSingleValueInputs } from '../../../src/utils/single-value';
import { EditOperation } from '../../../src/generated/graphql';

describe('isValueHeld', () => {
  it('compares dates as dates', () => {
    expect(isValueHeld('date', '2026-10-14T00:00:00.000Z', '2026-10-14T02:00:00+02:00')).toBe(true);
    expect(isValueHeld('date', '2026-10-14T00:00:00.000Z', '2025-01-01T00:00:00.000Z')).toBe(false);
    expect(isValueHeld('date', '2026-10-14T00:00:00.000Z', '')).toBe(false);
  });

  it('compares numbers as numbers', () => {
    expect(isValueHeld('numeric', 55, '055')).toBe(true);
    expect(isValueHeld('numeric', 1.5, '1.50')).toBe(true);
    expect(isValueHeld('numeric', 50, '20')).toBe(false);
    expect(isValueHeld('numeric', 0, '')).toBe(false);
  });

  it('compares booleans as booleans', () => {
    expect(isValueHeld('boolean', true, 'true')).toBe(true);
    expect(isValueHeld('boolean', true, true)).toBe(true);
    expect(isValueHeld('boolean', true, 'false')).toBe(false);
    expect(isValueHeld('boolean', 'true', true)).toBe(true);
    expect(isValueHeld('boolean', false, 'false')).toBe(true);
  });

  it('compares anything else as is', () => {
    expect(isValueHeld('string', 'high', 'high')).toBe(true);
    expect(isValueHeld('string', 'high', 'low')).toBe(false);
  });
});

describe('foldSingleValueOperations', () => {
  const remove = (...value: string[]) => ({ operation: 'remove', value });
  const replace = (...value: string[]) => ({ operation: 'replace', value });

  it('clears the value on a remove without value or with the value it holds', () => {
    expect(foldSingleValueOperations('string', 'high', [remove()])).toBeUndefined();
    expect(foldSingleValueOperations('string', 'high', [remove('high')])).toBeUndefined();
    expect(foldSingleValueOperations('string', 'high', [remove('low')])).toBe('high');
  });

  it('applies the operations in order', () => {
    expect(foldSingleValueOperations('string', 'high', [remove('low'), remove()])).toBeUndefined();
    expect(foldSingleValueOperations('string', 'high', [replace('low'), remove('low')])).toBeUndefined();
    expect(foldSingleValueOperations('string', 'high', [remove('high'), replace('low')])).toBe('low');
    expect(foldSingleValueOperations('numeric', 5, [remove('5')])).toBeUndefined();
  });
});

describe('resolveSingleValueInputs', () => {
  const incident = { entity_type: 'Incident', severity: 'high', x_opencti_score: 50, revoked: true };
  const remove = (key: string, ...value: string[]) => ({ key, operation: EditOperation.Remove, value });
  const replace = (key: string, ...value: string[]) => ({ key, operation: EditOperation.Replace, value });
  const add = (key: string, ...value: string[]) => ({ key, operation: EditOperation.Add, value });

  it('drops a remove of another value and turns a remove of the held value into a clear', () => {
    expect(resolveSingleValueInputs(incident, [remove('severity', 'low'), remove('x_opencti_score', '050')])).toEqual([remove('x_opencti_score')]);
    expect(resolveSingleValueInputs(incident, [remove('revoked', 'false')])).toEqual([]);
    expect(resolveSingleValueInputs({ entity_type: 'Incident' }, [remove('severity')])).toEqual([]);
  });

  it('turns the clear of a held boolean into a replace by false, there is no empty boolean', () => {
    const replaceFalse = { key: 'revoked', operation: EditOperation.Replace, value: [false] };
    expect(resolveSingleValueInputs(incident, [remove('revoked', 'true')])).toEqual([replaceFalse]);
    expect(resolveSingleValueInputs(incident, [remove('revoked')])).toEqual([replaceFalse]);
    const notRevoked = { ...incident, revoked: false };
    expect(resolveSingleValueInputs(notRevoked, [remove('revoked')])).toEqual([]);
  });

  it('folds the inputs of a key in order into one input at the place of the first one', () => {
    expect(resolveSingleValueInputs(incident, [replace('severity', 'low'), add('aliases', 'a'), remove('severity', 'high')]))
      .toEqual([replace('severity', 'low'), add('aliases', 'a')]);
    expect(resolveSingleValueInputs(incident, [replace('severity', 'low'), remove('severity', 'low')])).toEqual([remove('severity')]);
    expect(resolveSingleValueInputs(incident, [replace('severity', 'low'), replace('severity', 'high')])).toEqual([]);
  });

  it('turns every empty result into a clear, but not false nor 0', () => {
    const replaceWith = (key: string, value: unknown) => ({ key, operation: EditOperation.Replace, value: [value] });
    expect(resolveSingleValueInputs(incident, [replaceWith('severity', null), remove('severity', 'low')])).toEqual([remove('severity')]);
    expect(resolveSingleValueInputs(incident, [replace('severity', ''), remove('severity', 'low')])).toEqual([remove('severity')]);
    expect(resolveSingleValueInputs(incident, [replace('severity', 'low'), replaceWith('severity', null)])).toEqual([remove('severity')]);
    expect(resolveSingleValueInputs({ entity_type: 'Incident' }, [replaceWith('severity', null), remove('severity', 'low')])).toEqual([]);
    expect(resolveSingleValueInputs(incident, [replaceWith('x_opencti_score', 0), remove('x_opencti_score', '5')])).toEqual([replaceWith('x_opencti_score', 0)]);
    expect(resolveSingleValueInputs(incident, [replaceWith('revoked', false), replaceWith('revoked', false)])).toEqual([replaceWith('revoked', false)]);
  });

  it('keeps a lone add or replace, the multiple attributes and the references as they are', () => {
    const inputs = [replace('severity', 'high'), add('x_opencti_score', '60'), remove('aliases', 'a'), remove('aliases', 'b'), remove('objectLabel', 'l'), remove('createdBy', 'c')];
    expect(resolveSingleValueInputs(incident, inputs)).toEqual(inputs);
  });

  it('names the keys it folds', () => {
    const inputs = [replace('severity', 'high'), remove('x_opencti_score', '20'), replace('name', 'a'), replace('name', 'b'), remove('aliases', 'a'), remove('createdBy', 'c')];
    expect(foldedSingleValueKeys('Incident', inputs)).toEqual(['x_opencti_score', 'name']);
  });

  it('gives the same inputs when resolved again', () => {
    const inputs = [replace('severity', 'low'), remove('severity', 'low'), remove('x_opencti_score', '20'), replace('revoked', 'false'), remove('revoked', 'false'), remove('aliases', 'a')];
    const resolved = resolveSingleValueInputs(incident, inputs);
    expect(resolveSingleValueInputs(incident, resolved)).toEqual(resolved);
  });
});

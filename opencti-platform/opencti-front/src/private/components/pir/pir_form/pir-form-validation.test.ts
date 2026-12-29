/*
Copyright (c) 2021-2025 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is
licensed under the OpenCTI Enterprise Edition License (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*/

import { describe, expect, it } from 'vitest';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { PirCreationFormData } from './pir-form-utils';
import pirCreationValidation from './pir-form-validation';

const rule = {
  id: 'rule-1',
  kind: 'entity' as const,
  relationship_side: 'from' as const,
  filters: {
    mode: 'and',
    filters: [{ key: 'malware_types', values: ['ransomware'], operator: 'eq', mode: 'or' }],
    filterGroups: [],
  } as FilterGroup,
};

const criterion = {
  id: 'criterion-1',
  name: 'Ransomware',
  mode: 'and' as const,
  rules: [rule],
};

const custom: PirCreationFormData = {
  pir_type: 'THREAT_CUSTOM',
  name: 'Super PIR',
  description: '',
  pir_rescan_days: 0,
  confidence: 60,
  locations: [],
  sectors: [],
  entity_types_to_flag: ['Malware'],
  criteria: [criterion],
};

const isValid = (data: PirCreationFormData) => pirCreationValidation((message) => message).isValid(data);

describe('PIR creation validation', () => {
  it('accepts a custom PIR without locations nor sectors', async () => {
    expect(await isValid(custom)).toBe(true);
  });

  it('asks a custom PIR for at least one criterion', async () => {
    expect(await isValid({ ...custom, criteria: [] })).toBe(false);
  });

  it('asks every criterion for a name and at least one rule, and every rule for a condition', async () => {
    const emptyRule = { ...rule, id: 'rule-2', filters: { mode: 'and', filters: [], filterGroups: [] } };

    expect(await isValid({ ...custom, criteria: [{ ...criterion, name: ' ' }] })).toBe(false);
    expect(await isValid({ ...custom, criteria: [{ ...criterion, rules: [] }] })).toBe(false);
    expect(await isValid({ ...custom, criteria: [{ ...criterion, rules: [rule, emptyRule] }] })).toBe(false);
  });

  it('asks every relationship rule for a relationship type', async () => {
    const withRule = (filters: typeof rule.filters) => ({
      ...custom,
      criteria: [{ ...criterion, rules: [{ ...rule, kind: 'relationship' as const, filters }] }],
    });
    const relationshipType = { key: 'relationship_type', values: ['uses'], operator: 'eq', mode: 'or' };

    expect(await isValid(withRule(rule.filters))).toBe(false);
    expect(await isValid(withRule({ ...rule.filters, filters: [relationshipType] }))).toBe(true);
    expect(await isValid(withRule({
      ...rule.filters,
      filterGroups: [{ mode: 'and', filters: [relationshipType], filterGroups: [] }],
    }))).toBe(true);
  });

  it('keeps asking a threat landscape PIR for a location or a sector', async () => {
    const landscape: PirCreationFormData = { ...custom, pir_type: 'THREAT_LANDSCAPE', criteria: [] };

    expect(await isValid(landscape)).toBe(false);
    expect(await isValid({ ...landscape, sectors: [{ label: 'Energy', value: 'energy' }] })).toBe(true);
  });
});

describe('PIR creation validation: filters the API would change or refuse', () => {
  const condition = { mode: 'and', filters: [{ key: 'name', values: ['x'], operator: 'eq' }], filterGroups: [] };

  /** A custom PIR whose only rule holds one usable filter and the given one. */
  const withFilter = (filter: { key: string; values: unknown[]; operator?: string }) => ({
    ...custom,
    criteria: [{ ...criterion, rules: [{ ...rule, filters: { ...rule.filters, filters: [...rule.filters.filters, filter] } }] }],
  });

  it('refuses a filter left without a value, which would be dropped', async () => {
    expect(await isValid(withFilter({ key: 'name', values: [], operator: 'eq' }))).toBe(false);
    expect(await isValid(withFilter({
      key: 'dynamicTo',
      values: [{ ...condition, filters: [{ key: 'name', values: [] }] }],
    }))).toBe(false);
  });

  it('accepts an operator that needs no value', async () => {
    expect(await isValid(withFilter({ key: 'description', values: [], operator: 'nil' }))).toBe(true);
  });

  it('refuses a dynamic "in regards of" with a condition, and a dynamic filter inside another', async () => {
    expect(await isValid(withFilter({
      key: 'dynamicRegardingOf',
      values: [{ key: 'relationship_type', values: ['uses'] }, { key: 'dynamic', values: [condition] }],
    }))).toBe(false);
    expect(await isValid(withFilter({
      key: 'dynamicTo',
      values: [{ ...condition, filters: [{ key: 'dynamicTo', values: [condition] }] }],
    }))).toBe(false);
  });
});

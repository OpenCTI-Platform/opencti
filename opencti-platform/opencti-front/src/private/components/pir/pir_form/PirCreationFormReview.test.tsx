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

import React from 'react';
import { screen } from '@testing-library/react';
import { Formik } from 'formik';
import { describe, expect, it, vi } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import PirCreationFormReview from './PirCreationFormReview';
import { PirCreationFormData } from './pir-form-utils';

// The chips resolve their values on the server: only what they are given is checked here.
vi.mock('../../../../components/FilterIconButton', () => ({
  default: ({ filters }: { filters: { filters: { key: string }[] } }) => <span>{`chips of ${filters.filters[0].key}`}</span>,
}));

const toFilters = (key: string) => ({ mode: 'and', filters: [{ key, values: ['x'], operator: 'eq', mode: 'or' }], filterGroups: [] });

const values: PirCreationFormData = {
  pir_type: 'THREAT_CUSTOM',
  name: 'Super PIR',
  description: '',
  pir_rescan_days: 0,
  confidence: 60,
  locations: [],
  sectors: [],
  entity_types_to_flag: ['Malware'],
  criteria: [
    {
      id: 'criterion-1',
      name: 'Ransomware',
      mode: 'or',
      rules: [
        { id: 'rule-1', kind: 'entity', relationship_side: 'from', filters: toFilters('malware_types') },
        { id: 'rule-2', kind: 'relationship', relationship_side: 'to', filters: toFilters('entity_type') },
      ],
    },
    {
      id: 'criterion-2',
      name: 'Reported',
      mode: 'and',
      rules: [{ id: 'rule-3', kind: 'container', relationship_side: 'from', filters: toFilters('report_types') }],
    },
  ],
};

describe('Component: PirCreationFormReview', () => {
  it('shows each criterion with its rules, what they apply to and how they are joined', () => {
    testRender(
      <Formik<PirCreationFormData>
        initialValues={values}
        onSubmit={() => {}}
      >
        <PirCreationFormReview />
      </Formik>,
    );

    expect(screen.getByText('Ransomware')).toBeInTheDocument();
    expect(screen.getByText('Reported')).toBeInTheDocument();
    expect(screen.getByText('chips of malware_types')).toBeInTheDocument();
    expect(screen.getByText('chips of entity_type')).toBeInTheDocument();
    expect(screen.getByText('chips of report_types')).toBeInTheDocument();

    expect(screen.getByText('Its relationships (Target of the relationship)')).toBeInTheDocument();
    expect(screen.getByText('Its containers')).toBeInTheDocument();
    expect(screen.getByText('or')).toBeInTheDocument();
    // Said only where there are several rules to join.
    expect(screen.getByText('Any of these rules must match')).toBeInTheDocument();
    expect(screen.queryByText('All of these rules must match')).not.toBeInTheDocument();
  });

  it('shows the minimum confidence, which filters without being a criterion', () => {
    testRender(
      <Formik<PirCreationFormData>
        initialValues={values}
        onSubmit={() => {}}
      >
        <PirCreationFormReview />
      </Formik>,
    );

    expect(screen.getByText('Minimum confidence of the relationship')).toBeInTheDocument();
    expect(screen.getByText('60')).toBeInTheDocument();
  });
});

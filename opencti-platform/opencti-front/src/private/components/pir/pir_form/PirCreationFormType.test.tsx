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
import { Formik, FormikProps } from 'formik';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import PirCreationFormType from './PirCreationFormType';
import { PirCreationFormData } from './pir-form-utils';

interface TypeValues {
  pir_type?: string;
}

const { enabledFeatures } = vi.hoisted(() => ({ enabledFeatures: { flags: [] as string[] } }));
vi.mock('../../../../utils/hooks/useHelper', () => ({
  default: () => ({ isFeatureEnable: (flag: string) => enabledFeatures.flags.includes(flag) }),
}));

describe('Component: PirCreationFormType', () => {
  beforeEach(() => {
    enabledFeatures.flags = ['CUSTOM_PIR'];
  });

  it('only offers the threat landscape PIR without the feature flag', () => {
    enabledFeatures.flags = [];
    testRender(
      <Formik<TypeValues>
        initialValues={{ pir_type: undefined }}
        onSubmit={() => {}}
      >
        <PirCreationFormType />
      </Formik>,
    );

    expect(screen.getAllByRole('radio')).toHaveLength(1);
    expect(screen.queryByRole('radio', { name: 'Custom PIR' })).not.toBeInTheDocument();
  });

  it('sets the PIR type of the form to the option chosen', async () => {
    let formik: FormikProps<TypeValues> | undefined;
    const { user } = testRender(
      <Formik<TypeValues>
        initialValues={{ pir_type: undefined }}
        onSubmit={() => {}}
      >
        {(props) => {
          formik = props;
          return <PirCreationFormType />;
        }}
      </Formik>,
    );

    const group = screen.getByRole('radiogroup', { name: 'PIR type' });
    expect(group).toBeInTheDocument();
    expect(screen.getByRole('radio', { name: 'Custom PIR' })).not.toBeChecked();

    await user.click(screen.getByRole('radio', { name: 'Custom PIR' }));

    expect(screen.getByRole('radio', { name: 'Custom PIR' })).toBeChecked();
    expect(formik?.values.pir_type).toBe('THREAT_CUSTOM');
  });

  it('empties the fields of the other type when the type changes, and keeps the common ones', async () => {
    let formik: FormikProps<PirCreationFormData> | undefined;
    const initialValues: PirCreationFormData = {
      pir_type: 'THREAT_LANDSCAPE',
      name: 'Energy in Europe',
      description: 'Threats on energy',
      pir_rescan_days: 30,
      confidence: 60,
      locations: [{ label: 'Europe', value: 'europe' }],
      sectors: [{ label: 'Energy', value: 'energy' }],
      entity_types_to_flag: ['Malware'],
      criteria: [{ id: 'criterion-1', name: 'Ransomware', mode: 'and', rules: [] }],
    };
    const { user } = testRender(
      <Formik<PirCreationFormData>
        initialValues={initialValues}
        onSubmit={() => {}}
      >
        {(props) => {
          formik = props;
          return <PirCreationFormType />;
        }}
      </Formik>,
    );

    await user.click(screen.getByRole('radio', { name: 'Custom PIR' }));

    expect(formik?.values).toEqual({
      ...initialValues,
      pir_type: 'THREAT_CUSTOM',
      locations: [],
      sectors: [],
      entity_types_to_flag: [],
      criteria: [],
    });
  });
});

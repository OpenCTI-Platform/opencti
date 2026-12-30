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
import { screen, waitFor } from '@testing-library/react';
import { Formik, FormikProps } from 'formik';
import { describe, expect, it } from 'vitest';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import PirCreationFormGeneralSettings from './PirCreationFormGeneralSettings';
import { PirCreationFormData } from './pir-form-utils';
import pirCreationValidation from './pir-form-validation';
import { emptyFilterGroup } from '../../../../utils/filters/filtersUtils';

const FLAGGED_TYPES = 'Flagged types';
const CONFIDENCE = 'Minimum confidence of the relationship';

/**
 * Render the general settings of a PIR of a type, in a form.
 *
 * @param pirType The type of the PIR.
 * @param criteria The criteria already in the form.
 * @returns The user to interact with, and getters of the form values and errors.
 */
const renderGeneralSettings = (
  pirType: PirCreationFormData['pir_type'],
  criteria: PirCreationFormData['criteria'] = [],
) => {
  let formik: FormikProps<PirCreationFormData> | undefined;
  const initialValues: PirCreationFormData = {
    pir_type: pirType,
    name: '',
    description: '',
    pir_rescan_days: 30,
    confidence: 60,
    locations: [],
    sectors: [],
    entity_types_to_flag: [],
    criteria,
  };
  const { user } = testRender(
    <Formik<PirCreationFormData>
      initialValues={initialValues}
      validationSchema={pirCreationValidation((message) => message)}
      onSubmit={() => {}}
    >
      {(props) => {
        formik = props;
        return <PirCreationFormGeneralSettings />;
      }}
    </Formik>,
    {
      userContext: createMockUserContext({
        schema: {
          sdos: [{ id: 'Malware', label: 'Malware' }, { id: 'Report', label: 'Report' }],
          scos: [{ id: 'IPv4-Addr', label: 'IPv4-Addr' }],
          sros: [],
          smos: [],
          scrs: [],
          schemaRelationsTypesMapping: new Map(),
          schemaRelationsRefTypesMapping: new Map(),
          filterKeysSchema: new Map(),
        },
      }),
    },
  );
  return {
    user,
    getValues: () => formik?.values,
    getErrors: () => formik?.errors,
  };
};

describe('Component: PirCreationFormGeneralSettings', () => {
  it('asks the flagged types of a custom PIR and puts them in the form', async () => {
    const { user, getValues } = renderGeneralSettings('THREAT_CUSTOM');

    await user.click(screen.getByRole('combobox', { name: FLAGGED_TYPES }));
    await user.click(await screen.findByRole('option', { name: 'Report' }));

    expect(getValues()?.entity_types_to_flag).toEqual(['Report']);
  });

  it('empties the filters chosen for the previous flagged types, not the container ones', async () => {
    const filters = {
      mode: 'and',
      filters: [{ key: 'name', values: ['a'] }],
      filterGroups: [],
    };
    const rules = (['entity', 'relationship', 'container'] as const).map((kind) => ({
      id: kind,
      kind,
      relationship_side: 'from' as const,
      filters,
    }));
    const { user, getValues } = renderGeneralSettings('THREAT_CUSTOM', [
      { id: 'criterion', name: 'Kept', mode: 'and', rules },
    ]);

    await user.click(screen.getByRole('combobox', { name: FLAGGED_TYPES }));
    await user.click(await screen.findByRole('option', { name: 'Report' }));

    const criterion = getValues()?.criteria[0];
    expect(criterion?.name).toEqual('Kept');
    expect(criterion?.rules.map((rule) => rule.filters)).toEqual([emptyFilterGroup, emptyFilterGroup, filters]);
  });

  it('accepts the flagged types once chosen', async () => {
    const { user, getErrors } = renderGeneralSettings('THREAT_CUSTOM');

    await user.click(screen.getByRole('combobox', { name: FLAGGED_TYPES }));
    await user.click(await screen.findByRole('option', { name: 'Report' }));

    await waitFor(() => expect(getErrors()?.name).toBeDefined());
    expect(getErrors()?.entity_types_to_flag).toBeUndefined();
  });

  it('asks how far back the historic data is scanned', () => {
    renderGeneralSettings('THREAT_LANDSCAPE');

    expect(screen.getByRole('combobox', { name: /Historic look back/ })).toBeInTheDocument();
  });

  it('does not ask flagged types for a threat landscape PIR', () => {
    renderGeneralSettings('THREAT_LANDSCAPE');

    expect(screen.queryByRole('combobox', { name: FLAGGED_TYPES })).not.toBeInTheDocument();
  });

  it('asks the minimum confidence of a custom PIR', () => {
    renderGeneralSettings('THREAT_CUSTOM');

    expect(screen.getAllByText(CONFIDENCE).length).toBeGreaterThan(0);
  });

  it('leaves the minimum confidence of a threat landscape PIR to its criteria step', () => {
    renderGeneralSettings('THREAT_LANDSCAPE');

    expect(screen.queryByText(CONFIDENCE)).not.toBeInTheDocument();
  });
});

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
import { describe, expect, it } from 'vitest';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import PirCreationFormGeneralSettings from './PirCreationFormGeneralSettings';
import { PirCreationFormData } from './pir-form-utils';

const FLAGGED_TYPES = 'Flagged types';

/**
 * Render the general settings of a PIR of a type, in a form.
 *
 * @param pirType The type of the PIR.
 * @returns The user to interact with, and a getter of the form state.
 */
const renderGeneralSettings = (pirType: PirCreationFormData['pir_type']) => {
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
    criteria: [],
  };
  const { user } = testRender(
    <Formik<PirCreationFormData>
      initialValues={initialValues}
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
  };
};

describe('Component: PirCreationFormGeneralSettings', () => {
  it('asks the flagged types of a custom PIR and puts them in the form', async () => {
    const { user, getValues } = renderGeneralSettings('THREAT_CUSTOM');

    await user.click(screen.getByRole('combobox', { name: FLAGGED_TYPES }));
    await user.click(await screen.findByRole('option', { name: 'Report' }));

    expect(getValues()?.entity_types_to_flag).toEqual(['Report']);
  });

  it('does not ask flagged types for a threat landscape PIR', () => {
    renderGeneralSettings('THREAT_LANDSCAPE');

    expect(screen.queryByRole('combobox', { name: FLAGGED_TYPES })).not.toBeInTheDocument();
  });
});

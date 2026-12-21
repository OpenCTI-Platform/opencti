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
import testRender from '../../../../utils/tests/test-render';
import PirCreationFormType from './PirCreationFormType';

interface TypeValues {
  pir_type?: string;
}

describe('Component: PirCreationFormType', () => {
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
});

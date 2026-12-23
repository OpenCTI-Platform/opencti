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
import testRender, { createMockUserContext } from '../../../../../utils/tests/test-render';
import PirCreationFormCustomCriteria from './PirCreationFormCustomCriteria';
import { PirCreationFormData } from '../pir-form-utils';

/** Renders the criteria step of a custom PIR without any criterion. */
const renderCriteria = () => {
  let formik: FormikProps<PirCreationFormData> | undefined;
  const initialValues: PirCreationFormData = {
    pir_type: 'THREAT_CUSTOM',
    name: 'Super PIR',
    description: '',
    pir_rescan_days: 0,
    confidence: 60,
    locations: [],
    sectors: [],
    entity_types_to_flag: ['Malware'],
    criteria: [],
  };
  const { user } = testRender(
    <Formik<PirCreationFormData>
      initialValues={initialValues}
      onSubmit={() => {}}
    >
      {(props) => {
        formik = props;
        return <PirCreationFormCustomCriteria />;
      }}
    </Formik>,
    { userContext: createMockUserContext({ schema: { filterKeysSchema: new Map(), scos: [], sdos: [] } }) },
  );
  return {
    user,
    getCriteria: () => formik?.values.criteria ?? [],
  };
};

describe('Component: PirCreationFormCustomCriteria', () => {
  it('adds, names and removes criteria', async () => {
    const { user, getCriteria } = renderCriteria();
    const names = () => getCriteria().map(({ name }) => name);

    await user.click(screen.getByRole('button', { name: 'Add criterion' }));
    await user.type(screen.getByRole('textbox', { name: /Criterion name/ }), 'First');
    await user.click(screen.getByRole('button', { name: 'Add criterion' }));
    await user.type(screen.getAllByRole('textbox', { name: /Criterion name/ })[1], 'Second');

    expect(names()).toEqual(['First', 'Second']);

    await user.click(screen.getAllByRole('button', { name: 'Delete criterion' })[0]);

    expect(names()).toEqual(['Second']);
    expect(screen.getByRole('textbox', { name: /Criterion name/ })).toHaveValue('Second');
  });

  it('adds rules to a criterion and removes them, keeping at least one', async () => {
    const { user, getCriteria } = renderCriteria();
    const ruleIds = () => getCriteria()[0].rules.map(({ id }) => id);

    await user.click(screen.getByRole('button', { name: 'Add criterion' }));

    expect(screen.getByText('Criterion rules')).toBeInTheDocument();
    expect(ruleIds()).toHaveLength(1);
    expect(screen.queryByRole('button', { name: 'Remove rule' })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Add a new rule to the criterion' }));
    const [, second] = ruleIds();
    await user.click(screen.getAllByRole('button', { name: 'Remove rule' })[0]);

    expect(ruleIds()).toEqual([second]);
  });

  it('joins the rules of a criterion with AND, or with OR when chosen', async () => {
    const { user, getCriteria } = renderCriteria();

    await user.click(screen.getByRole('button', { name: 'Add criterion' }));
    await user.click(screen.getByRole('button', { name: 'Add a new rule to the criterion' }));

    expect(getCriteria()[0].mode).toBe('and');
    expect(screen.queryByText('or')).not.toBeInTheDocument();

    await user.click(screen.getByRole('combobox', { name: 'Rules operator' }));
    await user.click(await screen.findByRole('option', { name: 'or' }));

    expect(getCriteria()[0].mode).toBe('or');
    expect(screen.getAllByText('or').length).toBeGreaterThan(0);
  });

  it('asks the side of a relationship rule only, and keeps the kind chosen', async () => {
    const { user, getCriteria } = renderCriteria();
    const rule = () => getCriteria()[0].rules[0];
    const side = () => screen.queryByRole('combobox', { name: 'The flagged entity is' });

    await user.click(screen.getByRole('button', { name: 'Add criterion' }));

    expect(rule().kind).toBe('entity');
    expect(side()).not.toBeInTheDocument();

    await user.click(screen.getByRole('combobox', { name: 'Rule applies to' }));
    await user.click(await screen.findByRole('option', { name: 'Its relationships' }));

    expect(rule().kind).toBe('relationship');
    expect(side()).toBeInTheDocument();
    expect(screen.getByText('A relationship rule needs a relationship type filter.')).toBeInTheDocument();

    await user.click(screen.getByRole('combobox', { name: 'The flagged entity is' }));
    await user.click(await screen.findByRole('option', { name: 'Target of the relationship' }));

    expect(rule().relationship_side).toBe('to');
  });
});

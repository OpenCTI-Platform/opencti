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
import { useFormikContext } from 'formik';
import { describe, expect, it, vi } from 'vitest';
import { Drawer, DrawerContent, DrawerHeader } from '@filigran/design-system';
import testRender from '../../../../utils/tests/test-render';
import PirCreationForm from './PirCreationForm';

// The steps have their own tests: here each one is a button filling what the step asks for.
const { stepStub } = vi.hoisted(() => ({
  stepStub: (label: string, values: Record<string, unknown>) => () => {
    const { setValues, values: current } = useFormikContext<object>();

    return <button type="button" onClick={() => setValues({ ...current, ...values })}>{label}</button>;
  },
}));

vi.mock('./PirCreationFormType', () => ({
  default: stepStub('fill type', { pir_type: 'THREAT_CUSTOM' }),
}));
vi.mock('./PirCreationFormGeneralSettings', () => ({
  default: stepStub('fill settings', { name: 'Super PIR', entity_types_to_flag: ['Malware'] }),
}));
vi.mock('./pir_form_criteria/PirCreationFormCustomCriteria', () => ({
  default: stepStub('fill criteria', {
    criteria: [{
      id: 'criterion-1',
      name: 'Ransomware',
      mode: 'and',
      rules: [{
        id: 'rule-1',
        kind: 'entity',
        relationship_side: 'from',
        filters: { mode: 'and', filters: [{ key: 'name', values: ['x'], operator: 'eq', mode: 'or' }], filterGroups: [] },
      }],
    }],
  }),
}));
vi.mock('./PirCreationFormReview', () => ({ default: () => <p>review of the criteria</p> }));

describe('Component: PirCreationForm', () => {
  it('reviews a custom PIR after its criteria, and only there offers to create it', async () => {
    const onSubmit = vi.fn();
    const { user } = testRender(
      <Drawer open>
        <DrawerContent>
          <DrawerHeader title="PIR" closeLabel="Close" />
          <PirCreationForm submitting={false} onSubmit={onSubmit} />
        </DrawerContent>
      </Drawer>,
    );
    const next = () => screen.getByRole('button', { name: 'Next' });
    const create = () => screen.queryByRole('button', { name: 'Create' });

    await user.click(screen.getByRole('button', { name: 'fill type' }));
    await user.click(next());
    await user.click(screen.getByRole('button', { name: 'fill settings' }));
    await user.click(next());

    expect(next()).toBeDisabled();
    expect(create()).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'fill criteria' }));
    await user.click(next());

    expect(screen.getByText('review of the criteria')).toBeInTheDocument();

    await user.click(create() as HTMLElement);

    // The existing data of the last month is scanned unless the user picks another period.
    expect(onSubmit).toHaveBeenCalledWith(expect.objectContaining({ pir_rescan_days: 30 }), expect.anything());
  });
});

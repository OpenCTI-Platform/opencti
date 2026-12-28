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

import React, { ComponentProps } from 'react';
import { act, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { createTheme } from '@mui/material/styles';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import PirCreation from './PirCreation';
import { PirCreationFormData } from './pir-form-utils';

const DRAWER_TITLE = 'Create priority intelligence requirement';

// The real form, plus a button that submits it without walking through its steps.
vi.mock('./PirCreationForm', async (importOriginal) => {
  const { default: PirCreationForm } = await importOriginal<typeof import('./PirCreationForm')>();
  const data: PirCreationFormData = {
    pir_type: 'THREAT_LANDSCAPE',
    name: 'My PIR',
    description: '',
    pir_rescan_days: 0,
    confidence: 60,
    locations: [],
    sectors: [],
    entity_types_to_flag: [],
    criteria: [],
  };
  return {
    default: (props: ComponentProps<typeof PirCreationForm>) => (
      <>
        <PirCreationForm {...props} />
        <button type="button" onClick={() => props.onSubmit(data)}>Submit directly</button>
      </>
    ),
  };
});

describe('Component: PirCreation', () => {
  it('opens the creation form in a drawer, and gives the focus back to its button when cancelled', async () => {
    const { user } = testRender(
      <PirCreation paginationOptions={{ count: 25 }} />,
    );
    const createButton = screen.getByTestId('create-pir-button');

    await user.click(createButton);
    const drawer = await screen.findByRole('dialog', { name: DRAWER_TITLE });
    expect(drawer).toBeInTheDocument();
    // The popups of the filter editor live outside of the drawer, they must stay clickable.
    expect(document.body.style.pointerEvents).not.toBe('none');
    // And they are MUI ones, the drawer must be layered under them.
    expect(Number(drawer.style.getPropertyValue('--fds-z-overlay'))).toBeLessThan(createTheme().zIndex.modal);
    expect(drawer.style.getPropertyValue('--fds-z-overlay')).not.toBe('');

    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog', { name: DRAWER_TITLE })).not.toBeInTheDocument();
    });
    expect(createButton).toHaveFocus();
  });

  it.each(['MuiPopover-root', 'MuiPopper-root', 'MuiDialog-root'])(
    'leaves Escape to the popup of the filter editor that has the focus (%s)',
    async (popupClass) => {
      const { user } = testRender(
        <PirCreation paginationOptions={{ count: 25 }} />,
      );
      await user.click(screen.getByTestId('create-pir-button'));
      const drawer = await screen.findByRole('dialog', { name: DRAWER_TITLE });
      // Like the MUI popups, outside of the drawer.
      const popup = document.body.appendChild(document.createElement('div'));
      popup.className = popupClass;
      const field = popup.appendChild(document.createElement('input'));

      act(() => field.focus());
      await user.keyboard('{Escape}');

      expect(drawer).toHaveAttribute('data-state', 'open');
      popup.remove();
    },
  );

  it.each([
    ['view', 0],
    ['edit', 1],
  ])('in a draft the user has the "%s" right on, shows %i creation button', (currentUserAccessRight, count) => {
    testRender(
      <PirCreation paginationOptions={{ count: 25 }} />,
      { userContext: createMockUserContext({ me: { draftContext: { currentUserAccessRight } } }) },
    );

    expect(screen.queryAllByTestId('create-pir-button')).toHaveLength(count);
  });

  it('keeps the drawer and what was typed when the API rejects the PIR', async () => {
    const { user, relayEnv } = testRender(
      <PirCreation paginationOptions={{ count: 25 }} />,
    );
    await user.click(screen.getByTestId('create-pir-button'));
    await screen.findByRole('dialog', { name: DRAWER_TITLE });

    await user.click(screen.getByRole('button', { name: 'Submit directly' }));
    act(() => {
      relayEnv.mock.rejectMostRecentOperation(new Error('Invalid relationship type'));
    });

    expect(screen.getByRole('dialog', { name: DRAWER_TITLE })).toBeInTheDocument();
  });
});

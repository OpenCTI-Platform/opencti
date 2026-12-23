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
import { describe, expect, it } from 'vitest';
import { createTheme } from '@mui/material/styles';
import testRender from '../../../../utils/tests/test-render';
import PirCreation from './PirCreation';

const DRAWER_TITLE = 'Create priority intelligence requirement';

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
});

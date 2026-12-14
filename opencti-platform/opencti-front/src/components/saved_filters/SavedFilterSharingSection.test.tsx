import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { Formik } from 'formik';
import SavedFilterSharingSection from './SavedFilterSharingSection';
import testRender from '../../utils/tests/test-render';

vi.mock('../i18n', () => ({ useFormatter: () => ({ t_i18n: (message: string) => message }) }));
// The field searches the members of the platform: here it only stands for the list of who the item is shared with.
vi.mock('@components/common/form/AuthorizedMembersField', () => ({ default: () => <div>Shared with Alice</div> }));

const owner = { id: 'me', name: 'Me', entity_type: 'User' };
const renderSection = (props: Partial<React.ComponentProps<typeof SavedFilterSharingSection>> = {}) => testRender(
  <Formik initialValues={{ authorized_members: [] }} onSubmit={() => undefined}>
    <SavedFilterSharingSection owner={owner} {...props} />
  </Formik>,
);

describe('SavedFilterSharingSection', () => {
  it('shows who the item is shared with only once "Sharing" is opened, by default', () => {
    renderSection();
    expect(screen.getByRole('button', { name: 'Sharing' })).toHaveAttribute('aria-expanded', 'false');
  });

  it('shows who the item is shared with at once when it is asked', () => {
    renderSection({ defaultExpanded: true });
    expect(screen.getByRole('button', { name: 'Sharing' })).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByText('Shared with Alice')).toBeVisible();
  });
});

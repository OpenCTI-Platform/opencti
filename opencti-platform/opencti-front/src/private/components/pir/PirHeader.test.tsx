import React from 'react';
import { screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import testRender from '../../../utils/tests/test-render';
import PirHeader from './PirHeader';

vi.mock('react-relay', async (importOriginal) => ({
  ...await importOriginal<typeof import('react-relay')>(),
  useFragment: () => ({ id: 'pir-id', name: 'Ransomware', pir_type: 'THREAT_CUSTOM', creators: [], authorizedMembers: [] }),
}));
vi.mock('./pir_form/PirEdition', () => ({ default: () => null }));
vi.mock('../../../components/Breadcrumbs', () => ({ default: () => null }));
vi.mock('../../../utils/Security', () => ({ default: () => null }));

describe('Component: PirHeader', () => {
  it('says the type of the PIR next to its name', () => {
    testRender(<PirHeader data={{} as never} editionData={{} as never} />);

    expect(screen.getByText('Custom PIR')).toBeInTheDocument();
  });
});

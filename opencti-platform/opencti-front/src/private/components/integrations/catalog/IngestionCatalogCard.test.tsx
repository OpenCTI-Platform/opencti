import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../../../utils/tests/test-render';
import type { IngestionConnector } from './types';
import IngestionCatalogCard from './IngestionCatalogCard';

// The real upsell mounts the feedback drawer, which needs entity settings this test does not provide
vi.mock('@components/common/entreprise_edition/EnterpriseEditionButton', () => ({
  __esModule: true,
  default: ({ title }: { title: string }) => <button type="button" data-testid="enterprise-upsell">{title}</button>,
}));

const buildConnector = (overrides: Partial<IngestionConnector> = {}): IngestionConnector => ({
  title: 'MITRE ATT&CK',
  slug: 'mitre',
  description: 'Connector overview',
  short_description: 'Short description',
  logo: 'https://example.test/logo.png',
  use_cases: ['Enrichment'],
  solution_categories: null,
  license_type: null,
  verified: true,
  last_verified_date: '2026-09-18',
  playbook_supported: false,
  max_confidence_level: 100,
  support_version: '7.260700.0',
  subscription_link: 'https://example.test/vendor',
  source_code: 'https://example.test/source',
  manager_supported: true,
  container_version: '7.260700.0',
  compatibility: {
    is_compatible: true,
    latest_compatible_version: '7.260700.0',
    minimum_platform_version: null,
    maximum_platform_version: null,
  },
  container_image: 'example/test:7.260700.0',
  container_type: 'EXTERNAL_IMPORT',
  config_schema: {
    $schema: 'http://json-schema.org/draft-07/schema#',
    $id: 'test-schema',
    type: 'object',
    properties: {},
    required: [],
    additionalProperties: false,
  },
  ...overrides,
});

const renderCard = (connector: IngestionConnector) => testRender(
  <IngestionCatalogCard node={connector} isEnterpriseEdition={true} onClickDeploy={vi.fn()} />,
);

describe('IngestionCatalogCard', () => {
  it('shows the error observability of a connector only when its manifest says it is supported', () => {
    const { unmount } = renderCard(buildConnector({ error_observability: true }));
    expect(screen.getByRole('img', { name: 'This connector reports its errors to OpenCTI' })).toBeInTheDocument();
    unmount();
    const { unmount: unmountFalse } = renderCard(buildConnector({ error_observability: false }));
    expect(screen.queryByTestId('error-observability-indicator')).not.toBeInTheDocument();
    unmountFalse();
    renderCard(buildConnector());
    expect(screen.queryByTestId('error-observability-indicator')).not.toBeInTheDocument();
  });
});

import React from 'react';
import { describe, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../../../utils/tests/test-render';
import ErrorObservabilityIndicator from './ErrorObservabilityIndicator';

describe('ErrorObservabilityIndicator', () => {
  it('shows nothing when the manifest does not declare it', () => {
    testRender(<ErrorObservabilityIndicator errorObservability={null} />);
    testRender(<ErrorObservabilityIndicator />);
    expect(screen.queryByTestId('error-observability-indicator')).not.toBeInTheDocument();
  });

  it('shows nothing when the connector does not report its errors', () => {
    testRender(<ErrorObservabilityIndicator errorObservability={false} />);
    expect(screen.queryByTestId('error-observability-indicator')).not.toBeInTheDocument();
  });

  it('shows the indicator when the connector reports its errors', () => {
    testRender(<ErrorObservabilityIndicator errorObservability />);
    expect(screen.getByRole('img', { name: 'This connector reports its errors to OpenCTI' })).toBeInTheDocument();
  });

  it('lets keyboard users reach the indicator to open its tooltip', async () => {
    const { user } = testRender(<ErrorObservabilityIndicator errorObservability />);
    await user.tab();
    expect(screen.getByRole('img', { name: 'This connector reports its errors to OpenCTI' })).toHaveFocus();
  });
});

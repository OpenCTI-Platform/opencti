import React from 'react';
import { screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import testRender from '../../../../../utils/tests/test-render';
import TypeChangePreviewDetails, { type TypeChangePreviewDetailsData } from './TypeChangePreviewDetails';

const basePreview: TypeChangePreviewDetailsData = {
  sourceType: 'Malware',
  targetType: 'Tool',
  hasHiddenContent: true,
  fields: [
    { name: 'name', label: 'Name', kind: 'attribute', status: 'kept', value: 'Emotet', sourceValue: 'Emotet', survivorValue: 'Emotet' },
    { name: 'is_family', label: 'Is family', kind: 'attribute', status: 'note', value: null, sourceValue: 'true', survivorValue: null },
    { name: 'x_opencti_workflow_id', label: 'Workflow status', kind: 'attribute', status: 'reset', value: 'New', sourceValue: 'In Progress', survivorValue: null },
    { name: 'custom_score', label: 'Custom score', kind: 'custom', status: 'merged', value: 'High', sourceValue: 'High', survivorValue: 'Medium' },
  ],
  relationGroups: [
    { action: 'kept', relationshipType: 'uses', newRelationshipType: null, otherType: 'Attack-Pattern', side: 'from', count: 3, combined: 0 },
    { action: 'changed', relationshipType: 'exploits', newRelationshipType: 'targets', otherType: 'Vulnerability', side: 'from', count: 2, combined: 1 },
  ],
  content: [{ entityType: 'Report', count: 4 }],
};

describe('RFC-OCTI-0013/TST-005 TypeChangePreviewDetails', () => {
  it('renders fields, workflow reset transition, relation groups, hidden content and note warning in changeType mode', () => {
    testRender(<TypeChangePreviewDetails preview={basePreview} mode="changeType" />);

    expect(screen.getByText('Emotet')).toBeInTheDocument();
    expect(screen.getByText('true')).toBeInTheDocument();
    expect(screen.getByText('In Progress → New')).toBeInTheDocument();
    expect(screen.getByText('Custom')).toBeInTheDocument();
    expect(screen.getByText('Some content you can\'t see will also move')).toBeInTheDocument();
    expect(screen.getByText('This can\'t be undone.')).toBeInTheDocument();
    expect(screen.getByText(/saved in a note/)).toBeInTheDocument();
    expect(screen.getByText(/1 combined with an identical relation/)).toBeInTheDocument();
  });

  it('renders survivor and absorbed columns side by side in merge mode', () => {
    testRender(<TypeChangePreviewDetails preview={{ ...basePreview, hasHiddenContent: false, relationGroups: [] }} mode="merge" />);

    expect(screen.getByText('Does not exist on this type')).toBeInTheDocument();
    expect(screen.getByText('Medium')).toBeInTheDocument();
    expect(screen.getByText('No relations')).toBeInTheDocument();
    expect(screen.queryByText('Some content you can\'t see will also move')).not.toBeInTheDocument();
  });
});

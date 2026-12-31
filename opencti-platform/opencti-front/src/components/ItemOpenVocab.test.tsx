import React from 'react';
import { act, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import testRender from '../utils/tests/test-render';
import ItemOpenVocab from './ItemOpenVocab';

// The categories the backend serves (vocabularyCategories); this module otherwise preloads its query on the application environment at import time.
vi.mock('../utils/hooks/useVocabularyCategory', () => ({
  default: () => ({
    findCategory: (type: string) => ['attack_resource_level_ov'].find((c) => c === type.toLowerCase().replaceAll('-', '_')),
  }),
}));

// Renders the value without a display mode, and returns its markup before and after the vocabulary entries load
const renderResourceLevel = async (value: string) => {
  const { relayEnv, container } = testRender(<ItemOpenVocab type="attack-resource-level-ov" value={value} />);
  const plain = container.innerHTML;
  await act(async () => {
    relayEnv.mock.resolveMostRecentOperation({
      data: {
        vocabularies: {
          edges: [
            { node: { id: 'v1', name: 'government', description: null, color: '#fb8c00', order: 1 } },
            { node: { id: 'v2', name: 'club', description: null, color: null, order: 2 } },
          ],
        },
      },
    });
  });
  expect(screen.getByText(value)).toBeInTheDocument();
  return { plain, loaded: container.innerHTML };
};

describe('ItemOpenVocab without a display mode', () => {
  it('draws the value in the colour of its vocabulary entry', async () => {
    const { plain, loaded } = await renderResourceLevel('government');
    expect(loaded).not.toEqual(plain);
    expect(loaded).toContain('rgba(251, 140, 0');
  });

  it('keeps the plain tag when the entry has no colour', async () => {
    const { plain, loaded } = await renderResourceLevel('club');
    expect(loaded).toEqual(plain);
  });
});

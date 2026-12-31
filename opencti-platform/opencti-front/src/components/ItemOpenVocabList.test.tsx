import React from 'react';
import { act, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import testRender from '../utils/tests/test-render';
import { EMPTY_VALUE } from '../utils/String';
import ItemOpenVocabList from './ItemOpenVocabList';

// The categories the backend serves (vocabularyCategories); this module otherwise preloads its query on the application environment at import time.
vi.mock('../utils/hooks/useVocabularyCategory', () => ({
  default: () => ({
    findCategory: (type: string) => ['attack_motivation_ov'].find((c) => c === type),
  }),
}));

const renderMotivations = async (values: (string | null)[]) => {
  const { relayEnv } = testRender(<ItemOpenVocabList type="attack_motivation_ov" values={values} />);
  await act(async () => {
    relayEnv.mock.resolveMostRecentOperation({
      data: {
        vocabularies: {
          edges: [
            { node: { id: 'v1', name: 'accidental', description: null, color: '#fb8c00', order: 1 } },
            { node: { id: 'v2', name: 'coercion', description: null, color: '#1e88e5', order: 2 } },
            { node: { id: 'v3', name: 'dominance', description: null, color: null, order: 3 } },
          ],
        },
      },
    });
  });
};

// The markup of the tag that holds a value
const tagOf = (value: string) => screen.getByText(value).closest('[style]')?.outerHTML;

describe('ItemOpenVocabList', () => {
  it('draws each value in the colour of its own vocabulary entry', async () => {
    await renderMotivations(['accidental', 'coercion']);
    expect(tagOf('accidental')).toContain('rgba(251, 140, 0');
    expect(tagOf('accidental')).not.toContain('rgba(30, 136, 229');
    expect(tagOf('coercion')).toContain('rgba(30, 136, 229');
  });

  it('keeps a plain tag for a value whose entry has no colour and for a value no entry holds', async () => {
    await renderMotivations(['accidental', 'dominance', 'retired-value']);
    expect(tagOf('accidental')).toContain('rgba(251, 140, 0');
    expect(tagOf('dominance')).not.toContain('rgba(');
    expect(tagOf('retired-value')).not.toContain('rgba(');
  });

  it('draws a repeated value once and skips the empty ones', async () => {
    await renderMotivations(['accidental', null, 'accidental', '']);
    expect(screen.getAllByText('accidental')).toHaveLength(1);
    expect(screen.queryByText(EMPTY_VALUE)).not.toBeInTheDocument();
  });

  it.each([[undefined], [null], [[]], [[null]]])('shows the empty value for %j', (values) => {
    testRender(<ItemOpenVocabList type="attack_motivation_ov" values={values} />);
    expect(screen.getByText(EMPTY_VALUE)).toBeInTheDocument();
  });
});

import React from 'react';
import { Stack } from '@mui/material';
import ItemOpenVocab from '../../components/ItemOpenVocab';
import FieldOrEmpty from '../../components/FieldOrEmpty';
import type { VocabularyCategory } from '../hooks/__generated__/useVocabularyEntriesQuery.graphql';

// Without a category (observable types are entity types, not a vocabulary), the chip stays plain
export const renderSingleOpenVocab = (
  value: string | undefined,
  category: VocabularyCategory | undefined,
) => (
  <ItemOpenVocab
    displayMode="chip"
    type={category}
    value={value}
  />
);

export const renderOpenVocabList = (
  values: string[] | undefined,
  category: VocabularyCategory | undefined,
) => (
  <FieldOrEmpty source={values}>
    <Stack
      direction="row"
      sx={{
        flexWrap: 'wrap',
        gap: 1,
      }}
    >
      {values?.map((value) => (
        <ItemOpenVocab
          key={value}
          displayMode="chip"
          type={category}
          value={value}
        />
      ))}
    </Stack>
  </FieldOrEmpty>
);

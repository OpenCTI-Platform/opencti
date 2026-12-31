import { Stack } from '@mui/material';
import { EMPTY_VALUE } from '../utils/String';
import type { VocabularyCategory } from '../utils/hooks/__generated__/useVocabularyEntriesQuery.graphql';
import ItemOpenVocab from './ItemOpenVocab';

interface ItemOpenVocabListProps {
  type: VocabularyCategory;
  values?: readonly (string | null | undefined)[] | null;
}

// The values of a field that holds several entries of one vocabulary, each drawn as a single value is: a tag in the colour of its entry
const ItemOpenVocabList = ({ type, values }: ItemOpenVocabListProps) => {
  const uniqueValues = [...new Set(values)].filter((value) => !!value);
  if (uniqueValues.length === 0) {
    return <>{EMPTY_VALUE}</>;
  }
  return (
    <Stack
      direction="row"
      sx={{
        flexWrap: 'wrap',
        gap: 1,
      }}
    >
      {uniqueValues.map((value) => (
        <ItemOpenVocab key={value} type={type} value={value} />
      ))}
    </Stack>
  );
};

export default ItemOpenVocabList;

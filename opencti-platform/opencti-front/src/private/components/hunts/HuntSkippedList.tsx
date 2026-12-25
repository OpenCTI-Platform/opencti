import React from 'react';
import { Link as RouterLink } from 'react-router';
import { Box } from '@mui/material';
import { Text } from '@filigran/design-system';
import { useFormatter } from '../../../components/i18n';
import { huntSkipReasonLabel } from './huntUtils';

interface HuntSkippedListProps {
  skipped: ReadonlyArray<{ readonly entity_id: string; readonly entity_name: string; readonly reason: string }>;
  // The server lists a bounded number of them, and counts them all.
  count: number;
}

// What of the selection is left out, each with its reason.
const HuntSkippedList = ({ skipped, count }: HuntSkippedListProps) => {
  const { t_i18n } = useFormatter();
  if (count === 0) return null;
  return (
    <Box>
      <Text variant="content-compact" as="p">
        {t_i18n('{count, plural, one {# object is} other {# objects are}} not searched', { values: { count } })}
      </Text>
      <Box component="ul" sx={{ m: 0, pl: 2.5, maxHeight: 160, overflowY: 'auto' }}>
        {skipped.map((item) => (
          <li key={`${item.entity_id}-${item.reason}`}>
            <Text variant="content-caption">
              <RouterLink to={`/dashboard/id/${item.entity_id}`} className="text-feedback-info-primary">{item.entity_name}</RouterLink>
              {` · ${t_i18n(huntSkipReasonLabel(item.reason))}`}
            </Text>
          </li>
        ))}
      </Box>
      {count > skipped.length && (
        <Text variant="content-caption" as="p" className="text-default-secondary">
          {t_i18n('and {count} more', { values: { count: count - skipped.length } })}
        </Text>
      )}
    </Box>
  );
};

export default HuntSkippedList;

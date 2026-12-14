import React, { FunctionComponent, Suspense } from 'react';
import { SxProps } from '@mui/material/styles';
import Tag from '@common/tag/Tag';
import { EMPTY_VALUE } from '../utils/String';
import { customizedToneColor, severityTone } from '../utils/severityTone';
import useVocabularyEntries from '../utils/hooks/useVocabularyEntries';
import { useDashboardColorsEnabled } from '../utils/hooks/useWidgetValueColors';
import type { VocabularyCategory } from '../utils/hooks/__generated__/useVocabularyEntriesQuery.graphql';

interface ItemSeverityProps {
  label?: string | null;
  severity?: string | null;
  variant?: 'inList' | 'high';
  // TAS-1466 US.2: the vocabulary the severity comes from, whose customised colour the chip then draws
  // (absent for the CVSS severities, which belong to no vocabulary)
  vocabulary?: Extract<VocabularyCategory, 'case_severity_ov' | 'incident_severity_ov'>;
}

const sxStyle: SxProps = {
  textTransform: 'lowercase',
  '& :first-letter': {
    textTransform: 'uppercase',
  },
};

const VocabularySeverityTag: FunctionComponent<{ label?: string | null; severity: string; vocabulary: VocabularyCategory }> = ({
  label,
  severity,
  vocabulary,
}) => {
  const tone = severityTone(severity);
  const entry = useVocabularyEntries(vocabulary).get(severity);
  return <Tag label={label} severity={tone} color={customizedToneColor(tone, entry?.color)} sx={sxStyle} />;
};

const ItemSeverity: FunctionComponent<ItemSeverityProps> = ({
  label,
  severity,
  vocabulary,
}) => {
  const isDashboardColors = useDashboardColorsEnabled();
  if (!severity) {
    return <>{EMPTY_VALUE}</>;
  }
  const toneTag = <Tag label={label} severity={severityTone(severity)} sx={sxStyle} />;
  // Without DASHBOARD_COLORS (TAS-1466): the tone only, as before
  if (!vocabulary || !isDashboardColors) {
    return toneTag;
  }
  // The tone while the entries load
  return (
    <Suspense fallback={toneTag}>
      <VocabularySeverityTag label={label} severity={severity} vocabulary={vocabulary} />
    </Suspense>
  );
};
export default ItemSeverity;

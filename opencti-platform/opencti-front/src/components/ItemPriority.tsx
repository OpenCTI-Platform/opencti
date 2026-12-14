import React, { FunctionComponent, Suspense } from 'react';
import Tag from '@common/tag/Tag';
import { EMPTY_VALUE } from '../utils/String';
import { customizedToneColor, priorityTone } from '../utils/severityTone';
import useVocabularyEntries from '../utils/hooks/useVocabularyEntries';
import { useDashboardColorsEnabled } from '../utils/hooks/useWidgetValueColors';

interface ItemPriorityProps {
  label: string;
  priority?: string | null;
  variant?: 'inList';
}

// TAS-1466 US.2: a priority is an entry of case_priority_ov, whose customised colour the chip draws
const VocabularyPriorityTag: FunctionComponent<{ label: string; priority: string }> = ({ label, priority }) => {
  const tone = priorityTone(priority);
  const entry = useVocabularyEntries('case_priority_ov').get(priority);
  return <Tag label={label} severity={tone} color={customizedToneColor(tone, entry?.color)} />;
};

const ItemPriority: FunctionComponent<ItemPriorityProps> = ({
  label,
  priority,
}) => {
  const isDashboardColors = useDashboardColorsEnabled();
  if (!priority) {
    return <>{EMPTY_VALUE}</>;
  }
  // Without DASHBOARD_COLORS (TAS-1466): the tone only, as before
  if (!isDashboardColors) {
    return <Tag label={label} severity={priorityTone(priority)} />;
  }
  // The tone while the entries load
  return (
    <Suspense fallback={<Tag label={label} severity={priorityTone(priority)} />}>
      <VocabularyPriorityTag label={label} priority={priority} />
    </Suspense>
  );
};

export default ItemPriority;

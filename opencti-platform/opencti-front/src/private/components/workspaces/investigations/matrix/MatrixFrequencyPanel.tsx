import React, { useState } from 'react';
import { Input, Slider } from '@filigran/design-system';
import { useFormatter } from '../../../../../components/i18n';
import { clampFrequency } from './matrixFilters';

const PANEL_WIDTH = 320;
const FIELD_WIDTH = 80;

interface MatrixFrequencyPanelProps {
  /** The minimum applied, already within [1, max]. */
  value: number;
  /** The highest score left by the other filters in the kill chain shown. */
  max: number;
  onChange: (value: number) => void;
}

/** The minimum number of linked entities a technique needs to stay scored: a slider and a number field, always equal. */
const MatrixFrequencyPanel = ({ value, max, onChange }: MatrixFrequencyPanelProps) => {
  const { t_i18n } = useFormatter();
  // What is typed while it is not a number yet (an emptied field). Otherwise the field shows the value.
  const [draft, setDraft] = useState<string>();
  // With every score at 1 there is nothing to hide. Radix divides by max - min: the track keeps two steps, disabled.
  const disabled = max <= 1;

  const handleType = (typed: string) => {
    // A value outside the range is set to the nearest end at once, so the slider always shows what the field does.
    const next = clampFrequency(typed, max);
    setDraft(next === undefined ? typed : undefined);
    if (next !== undefined) onChange(next);
  };

  return (
    <div style={{ width: PANEL_WIDTH, display: 'flex', alignItems: 'center', gap: 16 }}>
      {/* Two distinct names: one name on both controls breaks getByLabel - see fds-migration/LIBRARY-FEEDBACK.md #48 */}
      <div style={{ flex: 1, minWidth: 0 }}>
        <Slider
          // Focused when the panel opens: the toolbar goes on to its thumb.
          data-autofocus=""
          aria-label={t_i18n('Minimum frequency')}
          min={1}
          max={disabled ? 2 : max}
          maxLabel={Math.max(max, 1)}
          step={1}
          showBounds
          disabled={disabled}
          value={[value]}
          onValueChange={([next]) => {
            setDraft(undefined);
            onChange(next);
          }}
        />
      </div>
      <div style={{ width: FIELD_WIDTH }}>
        <Input
          type="number"
          aria-label={t_i18n('Minimum frequency value')}
          min={1}
          max={max}
          step={1}
          disabled={disabled}
          value={draft ?? String(value)}
          onChange={(event) => handleType(event.target.value)}
          onBlur={() => setDraft(undefined)}
        />
      </div>
    </div>
  );
};

export default MatrixFrequencyPanel;

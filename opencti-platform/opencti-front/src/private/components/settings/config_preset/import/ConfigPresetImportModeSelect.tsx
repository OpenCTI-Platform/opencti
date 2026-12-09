import React, { FunctionComponent } from 'react';
import { Box } from '@mui/material';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue, Text } from '@filigran/design-system';
import { useFormatter } from '../../../../../components/i18n';
import { CONFIG_IMPORT_MODE_LABELS, ConfigImportMode, isConfigImportMode } from '../configImportMode';

interface ConfigPresetImportModeSelectProps {
  // What the choice is about: an item, or a type for the choice of all its items
  subject: string;
  // The modes the type supports, the choice is shown from two
  modes: ReadonlyArray<string>;
  // null: the items it stands for have different modes
  value: ConfigImportMode | null;
  // The accessible name next to the subject
  purpose: 'When it already exists' | 'Apply to all';
  disabled?: boolean;
  onChange: (mode: ConfigImportMode) => void;
}

// What the import does with an item that already exists, on its row, or with all those of a type, on the row of the type;
// nothing for a type with no choice
const ConfigPresetImportModeSelect: FunctionComponent<ConfigPresetImportModeSelectProps> = ({
  subject,
  modes,
  value,
  purpose,
  disabled,
  onChange,
}) => {
  const { t_i18n } = useFormatter();
  const supported = modes.filter(isConfigImportMode);
  if (supported.length < 2) {
    return null;
  }
  const label = `${subject}: ${t_i18n(purpose)}`;
  const sizingTexts = [...Object.values(CONFIG_IMPORT_MODE_LABELS), 'Mixed'].map((text) => t_i18n(text));
  return (
    <Select value={value ?? ''} disabled={disabled} onValueChange={(mode) => onChange(mode as ConfigImportMode)}>
      <SelectTrigger aria-label={label}>
        {/* As wide as its longest text, the same on every row whatever the mode or the modes of the type: every text it can show is laid out,
            hidden, in the cell of the value, so that the selects line up on the right of their rows without the room of a fixed width.
            The texts are drawn by CSS, not written in the page: the select reads as its value alone, to a screen reader as to a test */}
        <span style={{ display: 'grid' }}>
          {sizingTexts.map((text) => (
            <Text key={text} as="span" variant="content-base" aria-hidden style={{ gridArea: '1 / 1', visibility: 'hidden', whiteSpace: 'nowrap' }}>
              <Box component="span" data-sizing-text={text} sx={{ '&::before': { content: 'attr(data-sizing-text)' } }} />
            </Text>
          ))}
          {/* SelectValue hands its style to the value inside it, not to its own box: the cell is set on a box around it */}
          <span style={{ gridArea: '1 / 1', display: 'flex', alignItems: 'center' }}>
            <SelectValue placeholder={t_i18n('Mixed')}>{value ? t_i18n(CONFIG_IMPORT_MODE_LABELS[value]) : null}</SelectValue>
          </span>
        </span>
      </SelectTrigger>
      <SelectContent aria-label={label}>
        {supported.map((mode) => <SelectItem key={mode} value={mode}>{t_i18n(CONFIG_IMPORT_MODE_LABELS[mode])}</SelectItem>)}
      </SelectContent>
    </Select>
  );
};

export default ConfigPresetImportModeSelect;

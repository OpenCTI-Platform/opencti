// TAS-1466 (US.5): the "Color gradient" field of heatmap and map widgets, and of the dashboard (US.6).
import React from 'react';
import { useTheme } from '@mui/material/styles';
import { ColorPicker, Select, SelectContent, SelectItem, SelectLabel, SelectTrigger, SelectValue } from '@filigran/design-system';
import { useFormatter } from '../../../components/i18n';
import type { Theme } from '../../../components/Theme';
import { type ColorGradient, heatmapGradient } from '../../../utils/chartPalettes';

// The widget types drawn along a gradient
export const WIDGET_TYPES_WITH_GRADIENT = ['heatmap', 'map'];

const INHERIT = 'inherit';

interface WidgetColorGradientFieldProps {
  value: ColorGradient | null | undefined;
  onChange: (value: ColorGradient | null) => void;
  // The option that follows the level above: the dashboard gradient for a widget, the theme default for a dashboard
  inheritLabel?: string;
  label?: string;
  // Off for the theme: its level above is the platform Default
  withInherit?: boolean;
  disabled?: boolean;
  // What the inherit option resolves to, for the preview: the dashboard gradient for a widget, the theme one for a dashboard
  inherited?: ColorGradient | null;
}

const WidgetColorGradientField = ({
  value,
  onChange,
  inheritLabel = 'Dashboard gradient',
  label = 'Color gradient',
  withInherit = true,
  disabled = false,
  inherited = null,
}: WidgetColorGradientFieldProps) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const mode = theme.palette.mode;
  const selected = value?.id ?? (withInherit ? INHERIT : 'default');
  const preview = heatmapGradient(mode, value ?? (withInherit ? inherited : null));

  const select = (id: string) => {
    if (id === INHERIT || (!withInherit && id === 'default')) onChange(null);
    else if (id === 'custom') {
      // Starts from the ends of the Default gradient: only what differs has to be changed
      const defaults = heatmapGradient(mode, null);
      onChange({ id: 'custom', start: defaults[1], end: defaults[defaults.length - 1] });
    } else onChange({ id: 'default' });
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 20 }}>
      <Select value={selected} onValueChange={select} disabled={disabled}>
        <SelectLabel>{t_i18n(label)}</SelectLabel>
        <SelectTrigger>
          <SelectValue />
        </SelectTrigger>
        <SelectContent aria-label={t_i18n(label)}>
          {withInherit && <SelectItem value={INHERIT}>{t_i18n(inheritLabel)}</SelectItem>}
          <SelectItem value="default">{t_i18n('Default')}</SelectItem>
          <SelectItem value="custom">{t_i18n('Custom')}</SelectItem>
        </SelectContent>
      </Select>
      {value?.id === 'custom' && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 12 }}>
          <ColorPicker
            label={t_i18n('Start color (low values)')}
            value={value.start}
            onValueChange={(start) => onChange({ ...value, start: start.toLowerCase() })}
          />
          <ColorPicker
            label={t_i18n('End color (high values)')}
            value={value.end}
            onValueChange={(end) => onChange({ ...value, end: end.toLowerCase() })}
          />
        </div>
      )}
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12 }} aria-hidden="true">
        <span style={{ width: 26, height: 14, borderRadius: 2, background: preview[0], border: `1px solid ${theme.palette.divider}` }} />
        0
        <span style={{ flex: 1, height: 14, borderRadius: 2, background: `linear-gradient(90deg, ${preview.slice(1).join(', ')})` }} />
        max
      </div>
    </div>
  );
};

export default WidgetColorGradientField;

// TAS-1466 (US.3): the "Color palette" field of the widget Parameters step.
import React from 'react';
import { useTheme } from '@mui/material/styles';
import { Add, ArrowDownward, ArrowUpward, DeleteOutlined } from '@mui/icons-material';
import { Button, ColorPicker, IconButton, Select, SelectContent, SelectItem, SelectLabel, SelectTrigger, SelectValue } from '@filigran/design-system';
import { useFormatter } from '../../../components/i18n';
import type { Theme } from '../../../components/Theme';
import { CUSTOM_EDITOR_START_COUNT, CUSTOM_PALETTE_RULES, getPalettePreview, PREDEFINED_PALETTES, type WidgetColorPalette } from '../../../utils/chartPalettes';

// The widget types whose values are colored by the palette
export const WIDGET_TYPES_WITH_PALETTE = ['donut', 'polar-area', 'horizontal-bar', 'tree', 'distribution-list', 'wordcloud'];

const DASHBOARD_PALETTE = 'dashboard';

const Swatches = ({ colors }: { colors: string[] }) => (
  <span style={{ display: 'inline-flex', gap: 2, marginRight: 8 }} aria-hidden="true">
    {colors.map((color, index) => (
      <span key={`${color}-${index}`} style={{ width: 10, height: 14, borderRadius: 2, background: color }} />
    ))}
  </span>
);

interface WidgetColorPaletteFieldProps {
  value: WidgetColorPalette | null | undefined;
  onChange: (value: WidgetColorPalette | null) => void;
  // The option that follows the level above: the dashboard palette for a widget, the theme default for a dashboard
  inheritLabel?: string;
  label?: string;
}

const WidgetColorPaletteField = ({ value, onChange, inheritLabel = 'Dashboard palette', label = 'Color palette' }: WidgetColorPaletteFieldProps) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const mode = theme.palette.mode;
  const selected = value?.id ?? DASHBOARD_PALETTE;
  const customColors = value?.id === 'custom' ? value.colors : [];

  const select = (id: string) => {
    if (id === DASHBOARD_PALETTE) onChange(null);
    else if (id === 'custom') {
      // The editor starts from the colors of the palette selected so far: only what differs has to be changed
      onChange({ id: 'custom', colors: getPalettePreview(value, mode, CUSTOM_EDITOR_START_COUNT) });
    } else onChange({ id: id as 'default' | 'colorblind' });
  };
  const setColors = (colors: string[]) => onChange({ id: 'custom', colors });
  const move = (index: number, offset: number) => {
    const colors = [...customColors];
    const [color] = colors.splice(index, 1);
    colors.splice(index + offset, 0, color);
    setColors(colors);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 20 }}>
      <Select value={selected} onValueChange={select}>
        <SelectLabel>{t_i18n(label)}</SelectLabel>
        <SelectTrigger>
          <SelectValue />
        </SelectTrigger>
        <SelectContent aria-label={t_i18n(label)}>
          <SelectItem value={DASHBOARD_PALETTE}>
            <Swatches colors={getPalettePreview(null, mode)} />
            {t_i18n(inheritLabel)}
          </SelectItem>
          {PREDEFINED_PALETTES.map(({ id, label }) => (
            <SelectItem key={id} value={id}>
              <Swatches colors={getPalettePreview({ id }, mode)} />
              {t_i18n(label)}
            </SelectItem>
          ))}
          <SelectItem value="custom">{`+ ${t_i18n('Custom...')}`}</SelectItem>
        </SelectContent>
      </Select>
      <span style={{ fontSize: 12, color: theme.palette.text?.secondary }}>
        {t_i18n('Used for values without their own or vocabulary color.')}
      </span>
      {value?.id === 'custom' && (
        <ol style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: 8 }}>
          {customColors.map((color, index) => (
            <li key={index} style={{ display: 'flex', alignItems: 'flex-end', gap: 4 }}>
              <div style={{ flex: 1 }}>
                <ColorPicker
                  label={`${t_i18n('Color')} ${index + 1}`}
                  value={color}
                  onValueChange={(next) => setColors(customColors.map((c, i) => (i === index ? next.toLowerCase() : c)))}
                />
              </div>
              <IconButton
                variant="default"
                priority="tertiary"
                aria-label={t_i18n('Move up')}
                disabled={index === 0}
                onClick={() => move(index, -1)}
                icon={<ArrowUpward fontSize="small" />}
              />
              <IconButton
                variant="default"
                priority="tertiary"
                aria-label={t_i18n('Move down')}
                disabled={index === customColors.length - 1}
                onClick={() => move(index, 1)}
                icon={<ArrowDownward fontSize="small" />}
              />
              <IconButton
                variant="default"
                priority="tertiary"
                aria-label={t_i18n('Remove color')}
                disabled={customColors.length <= CUSTOM_PALETTE_RULES.minColors}
                onClick={() => setColors(customColors.filter((_, i) => i !== index))}
                icon={<DeleteOutlined fontSize="small" />}
              />
            </li>
          ))}
          <li>
            <Button
              variant="default"
              priority="tertiary"
              size="sm"
              startIcon={<Add fontSize="small" />}
              disabled={customColors.length >= CUSTOM_PALETTE_RULES.maxColors}
              onClick={() => setColors([...customColors, getPalettePreview(null, mode, customColors.length + 1).at(-1) ?? '#5c6bc0'])}
            >
              {t_i18n('Add color')}
            </Button>
          </li>
        </ol>
      )}
    </div>
  );
};

export default WidgetColorPaletteField;

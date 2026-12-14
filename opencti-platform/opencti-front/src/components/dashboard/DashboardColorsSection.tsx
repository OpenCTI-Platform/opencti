// TAS-1466 (US.6): the "Colors" section of the Update dashboard drawer: the palette and gradient every widget
// without its own follows.
import React, { useEffect, useRef, useState } from 'react';
import { Text } from '@filigran/design-system';
import WidgetColorPaletteField from '@components/widgets/WidgetColorPaletteField';
import WidgetColorGradientField from '@components/widgets/WidgetColorGradientField';
import { useFormatter } from '../i18n';
import { useThemeChartColors } from '../../utils/hooks/useWidgetValueColors';
import type { DashboardConfig } from './dashboard-types';

type DashboardColorsPatch = Pick<DashboardConfig, 'colorPalette' | 'colorGradient'>;

// The color editors report every drag frame: the dashboard is saved once the colors rest
const SAVE_DELAY_MS = 400;

interface DashboardColorsSectionProps {
  config: DashboardColorsPatch;
  onChange: (patch: DashboardColorsPatch) => void;
  // The theme form reuses the section (US.7) with its own labels and no level above the platform Default
  title?: string;
  paletteLabel?: string;
  gradientLabel?: string;
  inheritLabel?: string;
  withInherit?: boolean;
  disabled?: boolean;
}

const DashboardColorsSection = ({
  config,
  onChange,
  title = 'Colors',
  paletteLabel = 'Color palette of the dashboard',
  gradientLabel = 'Color gradient of the dashboard (heatmap, map)',
  inheritLabel = 'Theme default',
  withInherit = true,
  disabled = false,
}: DashboardColorsSectionProps) => {
  const { t_i18n } = useFormatter();
  // US.6: what "Theme default" resolves to, the palette of the viewer's theme
  const themeChartColors = useThemeChartColors();
  const [draft, setDraft] = useState<DashboardColorsPatch>({ colorPalette: config.colorPalette, colorGradient: config.colorGradient });
  const pending = useRef<DashboardColorsPatch>({});
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const latestOnChange = useRef(onChange);
  latestOnChange.current = onChange;

  const flush = () => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
    if (Object.keys(pending.current).length === 0) return;
    const patch = pending.current;
    pending.current = {};
    latestOnChange.current(patch);
  };
  // Leaving the drawer saves what is still waiting
  useEffect(() => () => flush(), []);

  const change = (patch: DashboardColorsPatch) => {
    setDraft((current) => ({ ...current, ...patch }));
    pending.current = { ...pending.current, ...patch };
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(flush, SAVE_DELAY_MS);
  };

  return (
    <div style={{ marginTop: 30 }}>
      <Text variant="title-md">{t_i18n(title)}</Text>
      <WidgetColorPaletteField
        label={paletteLabel}
        inheritLabel={inheritLabel}
        withInherit={withInherit}
        disabled={disabled}
        value={draft.colorPalette}
        onChange={(colorPalette) => change({ colorPalette })}
        inherited={withInherit ? themeChartColors.palette : null}
        resetLabel="Reset to theme default"
      />
      <WidgetColorGradientField
        label={gradientLabel}
        inheritLabel={inheritLabel}
        withInherit={withInherit}
        disabled={disabled}
        value={draft.colorGradient}
        onChange={(colorGradient) => change({ colorGradient })}
        inherited={withInherit ? themeChartColors.gradient : null}
      />
    </div>
  );
};

export default DashboardColorsSection;

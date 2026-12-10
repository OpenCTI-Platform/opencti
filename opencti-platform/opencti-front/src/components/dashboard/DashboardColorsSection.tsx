// TAS-1466 (US.6): the "Colors" section of the Update dashboard drawer: the palette and gradient every widget
// without its own follows.
import React, { useEffect, useRef, useState } from 'react';
import { Text } from '@filigran/design-system';
import WidgetColorPaletteField from '@components/widgets/WidgetColorPaletteField';
import WidgetColorGradientField from '@components/widgets/WidgetColorGradientField';
import { useFormatter } from '../i18n';
import type { DashboardConfig } from './dashboard-types';

type DashboardColorsPatch = Pick<DashboardConfig, 'colorPalette' | 'colorGradient'>;

// The color editors report every drag frame: the dashboard is saved once the colors rest
const SAVE_DELAY_MS = 400;

interface DashboardColorsSectionProps {
  config: DashboardConfig;
  onChange: (patch: DashboardColorsPatch) => void;
}

const DashboardColorsSection = ({ config, onChange }: DashboardColorsSectionProps) => {
  const { t_i18n } = useFormatter();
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
      <Text variant="title-md">{t_i18n('Colors')}</Text>
      <WidgetColorPaletteField
        label="Color palette of the dashboard"
        inheritLabel="Theme default"
        value={draft.colorPalette}
        onChange={(colorPalette) => change({ colorPalette })}
      />
      <WidgetColorGradientField
        label="Color gradient of the dashboard (heatmap, map)"
        inheritLabel="Theme default"
        value={draft.colorGradient}
        onChange={(colorGradient) => change({ colorGradient })}
      />
    </div>
  );
};

export default DashboardColorsSection;

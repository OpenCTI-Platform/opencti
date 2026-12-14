import { ReactNode, useMemo } from 'react';
import { ErrorBoundary } from '@components/Error';
import type { Widget, WidgetHost } from '../../utils/widget/widget';
import DashboardRawViz from './DashboardRawViz';
import DashboardRelationshipsViz from './DashboardRelationshipsViz';
import DashboardAuditsViz from './DashboardAuditsViz';
import DashboardEntitiesViz from './DashboardEntitiesViz';
import {
  useDashboardColors,
  useThemeChartColors,
  WidgetEntityTypesContext,
  widgetEntityTypes,
  WidgetGradientContext,
  WidgetPaletteContext,
} from '../../utils/hooks/useWidgetValueColors';
import type { DashboardConfig } from './dashboard-types';

interface DashboardVizProps {
  widget: Widget;
  config: DashboardConfig;
  host?: WidgetHost;
  popover?: ReactNode;
  refreshRate?: number | null;
}

const DashboardViz = ({
  widget,
  config,
  popover,
  host,
  refreshRate,
}: DashboardVizProps) => {
  const { perspective } = widget;
  // TAS-1466: the widget's own palette / gradient, else the dashboard's (US.6), else the viewer's theme's (US.7)
  const dashboardColors = useDashboardColors();
  const themeColors = useThemeChartColors();
  // US.2: the vocabulary of an attribute shared by several (severity) follows the entity types of the widget
  const entityTypes = useMemo(() => widgetEntityTypes(widget), [widget]);
  return (
    <ErrorBoundary>
      {/* TAS-1466: the palette of the widget reaches its chart without every wrapper passing it */}
      <WidgetPaletteContext.Provider value={widget.parameters?.colorPalette ?? dashboardColors.palette ?? themeColors.palette}>
        <WidgetGradientContext.Provider value={widget.parameters?.colorGradient ?? dashboardColors.gradient ?? themeColors.gradient}>
          <WidgetEntityTypesContext.Provider value={entityTypes}>
            {perspective === 'entities' && (
              <DashboardEntitiesViz
                widget={widget}
                config={config}
                popover={popover}
                host={host}
                refreshRate={refreshRate}
              />
            )}
            {perspective === 'relationships' && (
              <DashboardRelationshipsViz
                widget={widget}
                config={config}
                popover={popover}
                host={host}
                refreshRate={refreshRate}
              />
            )}
            {perspective === 'audits' && (
              <DashboardAuditsViz
                widget={widget}
                config={config}
                popover={popover}
                host={host}
                refreshRate={refreshRate}
              />
            )}
            {perspective === null && (
              <DashboardRawViz widget={widget} popover={popover} config={config} host={host} />
            )}
          </WidgetEntityTypesContext.Provider>
        </WidgetGradientContext.Provider>
      </WidgetPaletteContext.Provider>
    </ErrorBoundary>
  );
};

export default DashboardViz;

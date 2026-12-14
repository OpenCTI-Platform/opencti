import React, { useEffect } from 'react';
import { graphql, PreloadedQuery, usePreloadedQuery } from 'react-relay';
import { useNavigate, useParams } from 'react-router';
import ReactGridLayout, { useContainerWidth } from 'react-grid-layout';
import { ErrorBoundary } from '@components/Error';
import Loader, { LoaderVariant } from '../../components/Loader';
import { PublicDashboardQuery } from './__generated__/PublicDashboardQuery.graphql';
import useQueryLoading from '../../utils/hooks/useQueryLoading';
import { fromB64 } from '../../utils/String';
import usePublicDashboardWidgets from './dashboard/usePublicDashboardWidgets';
import PublicTopBar from './PublicTopBar';
import PublicDashboardHeader from './dashboard/PublicDashboardHeader';
import { useFormatter } from '../../components/i18n';
import type { DashboardManifest } from '../../components/dashboard/dashboard-types';
import useDashboardRefresh from '../../components/dashboard/useDashboardRefresh';
import DashboardRefreshControl from '../../components/dashboard/DashboardRefreshControl';
import { DashboardRefreshProvider } from '../../components/dashboard/DashboardRefreshContext';
import {
  DashboardColorsEnabledContext,
  useThemeChartColors,
  WidgetEntityTypesContext,
  widgetEntityTypes,
  WidgetGradientContext,
  WidgetPaletteContext,
} from '../../utils/hooks/useWidgetValueColors';
import { DASHBOARD_GRID_CONFIG } from '../../components/dashboard/dashboard-utils';

const publicDashboardQuery = graphql`
  query PublicDashboardQuery($uri_key: String!) {
    publicDashboardByUriKey(uri_key: $uri_key) {
      name
      enabled
      public_manifest
      dashboard_colors_enabled
    }
  }
`;

interface PublicDashboardComponentProps {
  queryRef: PreloadedQuery<PublicDashboardQuery>;
  uriKey: string;
}

const PublicDashboardComponent = ({
  queryRef,
  uriKey,
}: PublicDashboardComponentProps) => {
  const navigate = useNavigate();
  const { width, containerRef } = useContainerWidth();
  const { t_i18n } = useFormatter();

  const { publicDashboardByUriKey } = usePreloadedQuery(publicDashboardQuery, queryRef);
  const manifest = publicDashboardByUriKey?.public_manifest;
  const parsedManifest: DashboardManifest = JSON.parse(manifest ? fromB64(manifest) : '{}');
  const { widgets, config } = parsedManifest;
  // TAS-1466 US.7: the theme of the platform, the last level before the Default palette and gradient
  const themeColors = useThemeChartColors();
  const initialRefreshRateSeconds = config?.refresh_interval ?? 0;

  const {
    localRefreshRateSeconds,
    refreshToken,
    isAutoRefreshing,
    handleManualRefresh,
    handleRefreshRateChange,
  } = useDashboardRefresh({
    initialRefreshRateSeconds,
  });

  useEffect(() => {
    if (publicDashboardByUriKey === null || !publicDashboardByUriKey?.enabled) {
      navigate('/');
    }
  }, [publicDashboardByUriKey, navigate]);

  const {
    entityWidget,
    relationshipWidget,
    rawWidget,
    auditWidget,
  } = usePublicDashboardWidgets(uriKey, config);

  const onChangeRelativeDate = () => {};
  const onChangeStartDate = () => {};
  const onChangeEndDate = () => {};

  if (!publicDashboardByUriKey || !config) {
    return null;
  }

  const widgetsArray = Object.values(widgets ?? {});
  const widgetsWithLayout = widgetsArray.filter((w) => w.layout);

  return (
    <>
      <PublicTopBar title={t_i18n('Public dashboard')} />
      <DashboardRefreshProvider refreshToken={refreshToken}>
        <PublicDashboardHeader
          title={publicDashboardByUriKey?.name ?? ''}
          manifestConfig={config}
          onChangeRelativeDate={onChangeRelativeDate}
          onChangeStartDate={onChangeStartDate}
          onChangeEndDate={onChangeEndDate}
          actions={(
            <DashboardRefreshControl
              onRefresh={handleManualRefresh}
              interval={localRefreshRateSeconds}
              onIntervalChange={handleRefreshRateChange}
              isRefreshing={isAutoRefreshing}
            />
          )}
        />

        {/* TAS-1466: the anonymous visitors have no settings: the platform says whether DASHBOARD_COLORS is on */}
        <DashboardColorsEnabledContext.Provider value={publicDashboardByUriKey?.dashboard_colors_enabled ?? false}>
          <div ref={containerRef}>
            <ReactGridLayout
              className="layout"
              width={width}
              layout={widgetsWithLayout.map((w) => w.layout!)}
              // The grid of the private dashboards (DashboardContent), where the layouts are made. The container
              // padding, the margin by default, keeps the widgets aligned with the header.
              gridConfig={DASHBOARD_GRID_CONFIG}
              dragConfig={{ enabled: false }}
              resizeConfig={{ enabled: false }}
            >
              {widgetsWithLayout.map((widget) => (
                <div
                  key={widget.id}
                >
                  <ErrorBoundary>
                    {/* TAS-1466: the palette of the widget reaches its chart without every wrapper passing it */}
                    <WidgetPaletteContext.Provider value={widget.parameters?.colorPalette ?? config.colorPalette ?? themeColors.palette}>
                      <WidgetGradientContext.Provider value={widget.parameters?.colorGradient ?? config.colorGradient ?? themeColors.gradient}>
                        <WidgetEntityTypesContext.Provider value={widgetEntityTypes(widget)}>
                          {widget.perspective === 'entities' && entityWidget(widget)}
                          {widget.perspective === 'relationships' && relationshipWidget(widget)}
                          {widget.perspective === 'audits' && auditWidget(widget)}
                          {widget.perspective === null && rawWidget(widget)}
                        </WidgetEntityTypesContext.Provider>
                      </WidgetGradientContext.Provider>
                    </WidgetPaletteContext.Provider>
                  </ErrorBoundary>
                </div>
              ))}
            </ReactGridLayout>
          </div>
        </DashboardColorsEnabledContext.Provider>
      </DashboardRefreshProvider>

    </>
  );
};

const PublicDashboard = () => {
  const { uriKey } = useParams();
  if (!uriKey) return null;

  const normalizedUriKey = uriKey.toLowerCase();

  const queryRef = useQueryLoading<PublicDashboardQuery>(
    publicDashboardQuery,
    { uri_key: normalizedUriKey },
  );

  return queryRef ? (
    <React.Suspense fallback={<Loader variant={LoaderVariant.container} />}>
      <PublicDashboardComponent
        queryRef={queryRef}
        uriKey={normalizedUriKey}
      />
    </React.Suspense>
  ) : (
    <Loader variant={LoaderVariant.container} />
  );
};

export default PublicDashboard;

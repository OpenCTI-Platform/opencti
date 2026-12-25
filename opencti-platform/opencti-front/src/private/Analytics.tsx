/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import googleAnalytics from '@analytics/google-analytics';
import { RootSettings$data } from './__generated__/RootSettings.graphql';

const generateAnalyticsConfig = (settings: RootSettings$data) => {
  const isEnterpriseEdition = settings.platform_enterprise_edition.license_validated;
  const googleMeasurement = settings.analytics_google_analytics_v4;
  return {
    app: 'opencti',
    plugins: [
      googleAnalytics({
        measurementIds: [googleMeasurement],
        enabled: isEnterpriseEdition && !!googleMeasurement,
      }),
    ],
  };
};

export default generateAnalyticsConfig;

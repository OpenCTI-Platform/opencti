/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import React, { ReactNode } from 'react';
import type { WidgetHost } from '../../utils/widget/widget';
import useGranted, { SETTINGS_SECURITYACTIVITY, SETTINGS_SETACCESSES, VIRTUAL_ORGANIZATION_ADMIN } from 'src/utils/hooks/useGranted';
import useEnterpriseEdition from 'src/utils/hooks/useEnterpriseEdition';
import WidgetRenderContent, { type WidgetRenderGuards } from 'src/components/dashboard/WidgetRenderContent';

interface AuditsWidgetRenderContentParams extends WidgetRenderGuards {
  queryRef: unknown;
  host?: WidgetHost;
  children: ReactNode;
}

/**
 * Renders the common guard checks for audits widgets.
 * Returns the appropriate fallback component if a guard condition is met,
 * or wraps the children in a Suspense boundary when the queryRef is ready.
 */
const AuditsWidgetRenderContent = ({
  queryRef,
  host,
  children,
  ...renderGuards
}: AuditsWidgetRenderContentParams) => {
  const isGrantedToSettings = useGranted([SETTINGS_SETACCESSES, SETTINGS_SECURITYACTIVITY, VIRTUAL_ORGANIZATION_ADMIN]);
  const isEnterpriseEdition = useEnterpriseEdition();

  return (
    <WidgetRenderContent
      {...renderGuards}
      isGranted={isGrantedToSettings && isEnterpriseEdition}
      queryRef={queryRef}
      host={host}
    >
      {children}
    </WidgetRenderContent>
  );
};

export default AuditsWidgetRenderContent;

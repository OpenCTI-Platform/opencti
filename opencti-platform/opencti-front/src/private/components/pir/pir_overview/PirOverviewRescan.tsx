/*
Copyright (c) 2021-2025 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is
licensed under the OpenCTI Enterprise Edition License (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*/

import React from 'react';
import { Typography } from '@mui/material';
import { useTheme } from '@mui/material/styles';
import { useIntl } from 'react-intl';
import Tag from '@common/tag/Tag';
import { useFormatter } from '../../../../components/i18n';
import type { Theme } from '../../../../components/Theme';
import type { PirOverviewDetailsFragment$data } from './__generated__/PirOverviewDetailsFragment.graphql';

export type PirRescanData = NonNullable<PirOverviewDetailsFragment$data['pir_rescan']>;

const STATUS_LABELS: Record<string, string> = {
  PENDING: 'Pending',
  RUNNING: 'Running',
  COMPLETED: 'Completed',
  FAILED: 'Failed',
};

interface PirOverviewRescanProps {
  rescan?: PirRescanData | null;
}

/**
 * Line showing (nothing without a rescan) the progress of the rescan of a PIR: a status chip, with the counters in its tooltip.
 */
const PirOverviewRescan = ({ rescan }: PirOverviewRescanProps) => {
  const theme = useTheme<Theme>();
  const intl = useIntl();
  const { t_i18n, fldt } = useFormatter();

  if (!rescan) return null;

  const {
    status,
    step,
    step_count,
    checked,
    flagged,
    unflagged,
    refreshed,
    ended_at,
    error,
  } = rescan;

  /**
   * Text of the chip according to the status of the rescan.
   */
  const getLabel = () => {
    if (status === 'RUNNING') {
      // One message per label, so that each language orders its parts. The step count is not known before the first
      // save of the scan: the step is shown alone.
      return step_count > 0
        ? t_i18n('RUNNING step {n} of {m} · {checked} checked', {
            values: {
              n: Math.min(step + 1, step_count),
              m: step_count,
              checked: intl.formatNumber(checked),
            },
          })
        : t_i18n('RUNNING step {n} · {checked} checked', {
            values: {
              n: step + 1,
              checked: intl.formatNumber(checked),
            },
          });
    }
    if (status === 'COMPLETED' && ended_at) {
      return `${t_i18n('Completed').toUpperCase()} · ${fldt(ended_at)}`;
    }
    return t_i18n(STATUS_LABELS[status] ?? 'Failed').toUpperCase();
  };

  const tooltipLines = [
    `${t_i18n('Flagged')}: ${intl.formatNumber(flagged)}`,
    `${t_i18n('Unflagged')}: ${intl.formatNumber(unflagged)}`,
    `${t_i18n('Refreshed')}: ${intl.formatNumber(refreshed)}`,
    ...(error ? [`${t_i18n('Error')}: ${error}`] : []),
  ];

  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: theme.spacing(1) }}>
      <Typography variant="body2">{t_i18n('Rescan')}:</Typography>
      <Tag
        label={getLabel()}
        labelTextTransform="none"
        severity={status === 'FAILED' ? 'critical' : 'neutral'}
        tooltipTitle={(
          <div style={{ whiteSpace: 'pre-line' }}>
            {tooltipLines.join('\n')}
          </div>
        )}
      />
    </div>
  );
};

export default PirOverviewRescan;

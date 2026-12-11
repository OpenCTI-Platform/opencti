/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import Chart from '@components/common/charts/Chart';
import React from 'react';
import { useTheme } from '@mui/material/styles';
import type { Theme } from '../../../../components/Theme';

interface PirRadialScoreProps {
  value: number;
}

const PirRadialScore = ({ value }: PirRadialScoreProps) => {
  const theme = useTheme<Theme>();

  return (
    <Chart
      options={{
        chart: {
          offsetY: -6,
          sparkline: {
            enabled: true,
          },
        },
        plotOptions: {
          radialBar: {
            startAngle: -100,
            endAngle: 100,
            offsetX: -15,
            hollow: {
              size: '35%',
            },
            track: {
              show: true,
              background: theme.palette.background.accent,
            },
            dataLabels: {
              name: {
                show: false,
              },
              value: {
                color: theme.palette.text?.primary,
                offsetY: 4,
                formatter: (val: number) => `${val}`,
              },
            },
          },
        },
        colors: ['#8ac926'],
        fill: {
          type: 'gradient',
          gradient: {
            shade: 'dark',
            type: 'horizontal',
            gradientToColors: ['#f3722c'],
            stops: [0, 100],
          },
        },
        stroke: {
          lineCap: 'round',
        },
      }}
      series={[value]}
      type="radialBar"
      width="72px"
      height="64px"
    />
  );
};

export default PirRadialScore;

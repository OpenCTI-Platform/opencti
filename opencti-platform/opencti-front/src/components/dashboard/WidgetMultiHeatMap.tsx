import Chart, { OpenCTIChartProps } from '@components/common/charts/Chart';
import React, { useMemo } from 'react';
import { useTheme } from '@mui/material/styles';
import { ApexOptions } from 'apexcharts';
import { heatMapOptions, withChartAnimations } from '../../utils/Charts';
import type { Theme } from '../Theme';
import useTimeSeriesAxisFormatter from '../../utils/hooks/useTimeSeriesAxisFormatter';
import { heatmapGradient } from '../../utils/chartPalettes';
import { useWidgetGradient } from '../../utils/hooks/useWidgetValueColors';

interface WidgetMultiHeatMapProps {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  data: any[];
  minValue: number;
  maxValue: number;
  isStacked?: boolean;
  interval?: string | null;
  isAnimated?: boolean;
  // Off: the chart is drawn with its animations, but its updates are not animated
  isUpdateAnimated?: boolean;
  onMounted?: OpenCTIChartProps['onMounted'];
}

const WidgetMultiHeatMap = ({
  data,
  minValue,
  maxValue,
  isStacked = false,
  interval,
  isAnimated = true,
  isUpdateAnimated = true,
  onMounted,
}: WidgetMultiHeatMapProps) => {
  const theme = useTheme<Theme>();
  const axisFormatter = useTimeSeriesAxisFormatter(interval);
  // TAS-1466 US.5: the gradient of the widget, else of the dashboard, else today's Default
  const gradient = useWidgetGradient();
  const gradientKey = JSON.stringify(gradient ?? null);

  const options: ApexOptions = useMemo(() => {
    const gradientColors = heatmapGradient(theme.palette.mode, gradient);
    // The values are counts. Up to ten ranges of whole numbers, one after the other, color every value from 1 up to
    // the hottest cell: they share a width (`rangeWidth`, not to be confused with the time interval of the series),
    // and the last one ends at the hottest cell. 0 keeps its own color.
    // Without a value above 0 (or without values, whose bounds are infinite), only the color of 0 is used.
    const lowestValue = Math.max(1, minValue);
    const valuesCount = maxValue >= lowestValue ? maxValue - lowestValue + 1 : 0;
    const rangeWidth = Math.max(1, Math.ceil(valuesCount / 10));
    const colorRanges = Array.from({ length: Math.ceil(valuesCount / rangeWidth) }, (_, i) => ({
      from: lowestValue + i * rangeWidth,
      to: Math.min(lowestValue + (i + 1) * rangeWidth - 1, maxValue),
      color: gradientColors[i + 1],
    }));
    colorRanges.push({
      from: 0,
      to: 0,
      color: gradientColors[0],
    });

    const chartOptions = heatMapOptions(
      theme,
      true,
      axisFormatter,
      undefined,
      undefined,
      isStacked,
      colorRanges,
    ) as ApexOptions;
    return withChartAnimations(chartOptions, isAnimated, isUpdateAnimated) as ApexOptions;
  }, [theme, isStacked, maxValue, minValue, axisFormatter, isAnimated, isUpdateAnimated, gradientKey]);

  return (
    <Chart
      options={options}
      series={data}
      type="heatmap"
      width="100%"
      height="100%"
      onMounted={onMounted}
    />
  );
};

export default WidgetMultiHeatMap;

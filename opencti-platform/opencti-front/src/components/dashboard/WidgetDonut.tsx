import Chart, { OpenCTIChartProps } from '@components/common/charts/Chart';
import React, { useMemo } from 'react';
import { useTheme } from '@mui/material/styles';
import type { ApexOptions } from 'apexcharts';
import { donutChartOptions } from '../../utils/Charts';
import type { Theme } from '../Theme';
import useDistributionGraphData from '../../utils/hooks/useDistributionGraphData';

interface WidgetDonutProps {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  data: readonly any[];
  groupBy: string;
  onMounted?: OpenCTIChartProps['onMounted'];
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const legacyDonutColors = (data: readonly any[], mode: 'light' | 'dark'): string[] => {
  const readable = (color?: string | null) => (mode === 'light' && color === '#ffffff' ? '#000000' : color);
  let chartColors: (string | null | undefined)[] = [];
  if (data.at(0)?.entity?.color) chartColors = data.map((n) => readable(n.entity?.color));
  if (data.at(0)?.entity?.x_opencti_color) chartColors = data.map((n) => readable(n.entity?.x_opencti_color));
  if (data.at(0)?.entity?.template?.color) chartColors = data.map((n) => readable(n.entity?.template.color));
  return chartColors.filter((o): o is string => !!o);
};

const WidgetDonut = ({
  data,
  groupBy,
  onMounted,
}: WidgetDonutProps) => {
  const theme = useTheme<Theme>();
  const { buildWidgetLabelsOption, buildWidgetValueColors, isDashboardColors } = useDistributionGraphData();

  const chartData = useMemo(() => data.map((n) => n.value), [data]);
  // TAS-1466: own › vocabulary › palette color of each value, never its rank; without DASHBOARD_COLORS, as before:
  // the own colors of the values when the first one has some, else the colors of the chart by position
  const chartColors = isDashboardColors ? buildWidgetValueColors(data, groupBy) : legacyDonutColors(data, theme.palette.mode);
  const colorsKey = chartColors.join(',');

  const options: ApexOptions = useMemo(() => {
    const labels = buildWidgetLabelsOption(data, groupBy);
    return donutChartOptions(
      theme,
      labels,
      'bottom',
      false,
      chartColors,
    ) as ApexOptions;
  }, [data, groupBy, theme, colorsKey]);

  return (
    <Chart
      options={options}
      series={chartData}
      type="donut"
      width="100%"
      height="100%"
      onMounted={onMounted}
    />
  );
};

export default WidgetDonut;

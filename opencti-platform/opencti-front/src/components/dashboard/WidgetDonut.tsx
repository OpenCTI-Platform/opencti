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

const WidgetDonut = ({
  data,
  groupBy,
  onMounted,
}: WidgetDonutProps) => {
  const theme = useTheme<Theme>();
  const { buildWidgetLabelsOption, buildWidgetValueColors } = useDistributionGraphData();

  const chartData = useMemo(() => data.map((n) => n.value), [data]);
  // TAS-1466: own › vocabulary › palette color of each value, never its rank
  const chartColors = buildWidgetValueColors(data, groupBy);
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

import Chart, { OpenCTIChartProps } from '@components/common/charts/Chart';
import React, { useMemo } from 'react';
import { useTheme } from '@mui/material/styles';
import { ApexOptions } from 'apexcharts';
import { useFormatter } from '../i18n';
import { treeMapOptions } from '../../utils/Charts';
import { getMainRepresentative, isFieldForIdentifier } from '../../utils/defaultRepresentatives';
import { simpleNumberFormat } from '../../utils/Number';
import useDistributionGraphData from '../../utils/hooks/useDistributionGraphData';

interface WidgetTreeProps {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  data: readonly any[];
  groupBy: string;
  onMounted?: OpenCTIChartProps['onMounted'];
  isDistributed?: boolean;
}

const WidgetTree = ({
  data,
  groupBy,
  onMounted,
  isDistributed = false,
}: WidgetTreeProps) => {
  const theme = useTheme();
  const { t_i18n } = useFormatter();
  const { buildWidgetValueColors, isDashboardColors } = useDistributionGraphData();
  // TAS-1466: a distributed tree draws each value in its own › vocabulary › palette color, never by rank
  // (without DASHBOARD_COLORS, the colors of the chart, as before)
  const valueColors = isDistributed && isDashboardColors ? buildWidgetValueColors(data, groupBy) : [];
  const colorsKey = valueColors.join(',');

  const series = useMemo(() => {
    const chartData = data.map((n, index) => {
      const item: { x: string; y: number; fillColor?: string } = { x: n.label, y: n.value };
      if (valueColors[index]) item.fillColor = valueColors[index];
      if (isFieldForIdentifier(groupBy)) {
        item.x = getMainRepresentative(n.entity);
      } else if (groupBy === 'entity_type' && t_i18n(`entity_${n.label}`) !== `entity_${n.label}`) {
        item.x = t_i18n(`entity_${n.label}`);
      }
      return item;
    });
    return [{ data: chartData }];
  }, [data, groupBy, t_i18n, colorsKey]);

  const options: ApexOptions = useMemo(() => {
    return treeMapOptions(
      theme,
      simpleNumberFormat,
      'bottom',
      isDistributed,
    ) as ApexOptions;
  }, [theme, isDistributed]);

  return (
    <Chart
      options={options}
      series={series}
      type="treemap"
      width="100%"
      height="100%"
      onMounted={onMounted}
    />
  );
};

export default WidgetTree;

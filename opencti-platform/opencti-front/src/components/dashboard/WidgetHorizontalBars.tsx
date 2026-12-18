import Chart, { OpenCTIChartProps } from '@components/common/charts/Chart';
import React, { useMemo } from 'react';
import { useTheme } from '@mui/material/styles';
import { useNavigate } from 'react-router';
import { ApexOptions } from 'apexcharts';
import { horizontalBarsChartOptions } from '../../utils/Charts';
import { simpleNumberFormat } from '../../utils/Number';
import type { Theme } from '../Theme';
import { useFormatter } from '../i18n';
import { EMPTY_VALUE } from '../../utils/String';

// A distribution on a date attribute labels its bars with ISO dates; some labels are epoch milliseconds.
const ISO_DATE_TIME = /^\d{4}-\d{2}-\d{2}T/;
const EPOCH_MILLISECONDS = /^\d{11,}$/;

interface WidgetHorizontalBarsProps {
  series: ApexAxisChartSeries;
  distributed?: boolean;
  stacked?: boolean;
  total?: boolean;
  legend?: boolean;
  categories?: string[];
  redirectionUtils?: {
    id?: string;
    entity_type?: string;
  }[];
  stackType?: string;
  onMounted?: OpenCTIChartProps['onMounted'];
}

const WidgetHorizontalBars = ({
  series,
  distributed,
  stacked,
  total,
  legend,
  categories,
  redirectionUtils,
  stackType,
  onMounted,
}: WidgetHorizontalBarsProps) => {
  const theme = useTheme<Theme>();
  const navigate = useNavigate();
  const { idd } = useFormatter();

  const options: ApexOptions = useMemo(() => {
    const getFormattedValue = (value: string | number) => {
      if (typeof value === 'number') {
        return simpleNumberFormat(value);
      }
      let date: string | number | undefined;
      if (ISO_DATE_TIME.test(value)) date = value;
      else if (EPOCH_MILLISECONDS.test(value)) date = Number(value);
      if (date === undefined) return value;
      const formatted = idd(date);
      return formatted === EMPTY_VALUE ? value : formatted;
    };

    return horizontalBarsChartOptions(
      theme,
      true,
      simpleNumberFormat,
      getFormattedValue,
      distributed,
      navigate,
      redirectionUtils,
      stacked,
      total,
      categories,
      legend,
      stackType,
    ) as ApexOptions;
  }, [
    theme,
    idd,
    categories,
    distributed,
    legend,
    redirectionUtils,
    stacked,
    stackType,
    total,
  ]);

  return (
    <Chart
      options={options}
      series={series}
      type="bar"
      width="100%"
      height="100%"
      onMounted={onMounted}
    />
  );
};

export default WidgetHorizontalBars;

import { useTheme } from '@mui/material/styles';
import { useFormatter } from '../../components/i18n';
import { getMainRepresentative, isFieldForIdentifier } from '../defaultRepresentatives';
import type { Widget } from '../widget/widget';
import { type DistributionColorNode, resolveDistributionColors, useDashboardColorsEnabled, useVocabularyColorStore, useWidgetPalette } from './useWidgetValueColors';
import { itemColor } from '../Colors';
import type { Theme } from '../../components/Theme';

// common type compatible with all distribution queries
type DistributionNode = {
  readonly label: string;
  readonly value?: number | null;

  readonly entity?: {
    readonly entity_type?: string;
    readonly id?: string;
    // when colors are requested from Labels, Markings or Status for instance
    readonly color?: string | null;
    readonly x_opencti_color?: string | null;
    readonly template?: {
      readonly color?: string | null;
    } | null;
    // workspaces
    readonly type?: string;
  } | null;
};

export type DistributionQueryData = ReadonlyArray<DistributionNode | null | undefined>;

type Selection = Widget['dataSelection'][0];

/**
 * The color of a value as the charts drew it before DASHBOARD_COLORS (TAS-1466), still used while the flag is off: a hash
 * of the value (of its entity type for an entity), else its own color; white is drawn black in the light theme.
 */
export const legacyDistributionNodeColor = (n: DistributionColorNode, attribute: string | null | undefined, mode: 'light' | 'dark') => {
  let color = isFieldForIdentifier(attribute ?? undefined)
    ? itemColor(n.entity?.entity_type)
    : itemColor(n.label);
  if (n.entity?.color) {
    color = mode === 'light' && n.entity.color === '#ffffff' ? '#000000' : n.entity.color;
  }
  if (n.entity?.x_opencti_color) {
    color = mode === 'light' && n.entity.x_opencti_color === '#ffffff' ? '#000000' : n.entity.x_opencti_color;
  }
  if (n.entity?.template?.color) {
    color = mode === 'light' && n.entity.template.color === '#ffffff' ? '#000000' : n.entity.template.color;
  }
  return color;
};

const useDistributionGraphData = () => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  // TAS-1466: one resolver for every distribution widget (own › vocabulary › palette, never the rank), behind DASHBOARD_COLORS
  const isDashboardColors = useDashboardColorsEnabled();
  const palette = useWidgetPalette();
  const vocabularyColorsOf = useVocabularyColorStore();

  /**
   * The color of each value of a distribution, in its order: own color › vocabulary color › hash of the value in the
   * palette of the widget. Two values of a widget never share a color while the palette has free ones.
   */
  const buildWidgetValueColors = (
    distributionData: ReadonlyArray<DistributionColorNode | null | undefined>,
    groupBy: string | null | undefined,
  ) => (
    resolveDistributionColors(
      distributionData,
      groupBy,
      palette,
      theme.palette.mode,
      vocabularyColorsOf(groupBy),
      theme.palette.common?.grey,
    )
  );

  const buildDistributionGraphData = (distributionData: DistributionQueryData, selection: Selection) => {
    const valueColors = isDashboardColors ? buildWidgetValueColors(distributionData, selection.attribute) : [];
    return distributionData.map((n, index) => {
      if (!n) return { x: 'Unknown', y: 'Unknown' };
      let { label } = n;
      if (isFieldForIdentifier(selection.attribute ?? undefined)) {
        label = getMainRepresentative(n.entity) || n.label;
      } else if (selection.attribute === 'entity_type' && t_i18n(`entity_${n.label}`) !== `entity_${n.label}`) {
        label = t_i18n(`entity_${n.label}`);
      }
      return {
        x: label,
        y: n.value,
        fillColor: isDashboardColors ? valueColors[index] : legacyDistributionNodeColor(n, selection.attribute, theme.palette.mode),
      };
    });
  };

  const buildDistributionRedirectionUtils = (distributionData: DistributionQueryData) => {
    return distributionData.flatMap((n) => {
      if (!n || !n.entity || !n.entity.id) return [];
      return {
        id: n.entity.id,
        entity_type: n.entity?.entity_type === 'Workspace' ? n.entity.type : n.entity.entity_type,
      };
    });
  };

  /**
   * Conveniently build the series (chart data) and redirectionUtils props for a Widget
   * from the distribution query results and the selection config.
   * @param distributionData
   * @param selection
   * @param defaultGraphLabel
   */
  const buildWidgetProps = (distributionData: DistributionQueryData, selection: Selection, defaultGraphLabel: string) => {
    return {
      series: [{
        name: selection.label || t_i18n(defaultGraphLabel),
        data: buildDistributionGraphData(distributionData, selection),
      }],
      redirectionUtils: buildDistributionRedirectionUtils(distributionData),
    };
  };

  /**
   * Build from query data the labels to use in the graph.
   * @param distributionData
   * @param groupBy
   */
  const buildWidgetLabelsOption = (distributionData: DistributionQueryData, groupBy: string) => {
    return distributionData.map((n) => {
      if (!n || n.label === 'unknown') return 'Unknown';
      if (isFieldForIdentifier(groupBy)) {
        return getMainRepresentative(n.entity);
      }
      if (groupBy === 'entity_type' && t_i18n(`entity_${n.label}`) !== `entity_${n.label}`) {
        return t_i18n(`entity_${n.label}`);
      }
      return n.label;
    });
  };

  /**
   * Build from query data the labels to use in the graph.
   * @param distributionData
   * @param groupBy
   */
  const buildWidgetWordCloudOption = (distributionData: DistributionQueryData, groupBy: string) => {
    return distributionData.map((n) => {
      if (!n || n.label === 'unknown') return { text: 'Unknown', value: 0 };
      if (isFieldForIdentifier(groupBy)) {
        return { text: getMainRepresentative(n.entity), value: n.value ?? 0 };
      }
      if (groupBy === 'entity_type' && t_i18n(`entity_${n.label}`) !== `entity_${n.label}`) {
        return { text: t_i18n(`entity_${n.label}`), value: n.value ?? 0 };
      }
      return { text: n.label, value: n.value ?? 0 };
    });
  };

  const buildWidgetColorsOptions = (distributionData: DistributionQueryData, groupBy: string) => {
    if (isDashboardColors) return buildWidgetValueColors(distributionData, groupBy);
    // Before DASHBOARD_COLORS: the colors of the chart, by position, unless the values have their own
    if (
      !distributionData.at(0)?.entity?.color
      && !distributionData.at(0)?.entity?.x_opencti_color
      && !distributionData.at(0)?.entity?.template?.color
    ) {
      return [];
    }
    return distributionData.map((n) => {
      if (!n) return '#000000';
      return legacyDistributionNodeColor(n, groupBy, theme.palette.mode);
    });
  };

  return {
    buildWidgetProps,
    buildWidgetLabelsOption,
    buildWidgetColorsOptions,
    buildWidgetValueColors,
    buildWidgetWordCloudOption,
    isDashboardColors,
  };
};

export default useDistributionGraphData;

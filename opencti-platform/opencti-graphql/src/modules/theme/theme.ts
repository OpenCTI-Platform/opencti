import { v4 as uuidv4 } from 'uuid';
import { ABSTRACT_INTERNAL_OBJECT } from '../../schema/general';
import { registerDefinition, type ModuleDefinition } from '../../schema/module';
import { type StixTheme, type StoreEntityTheme } from './theme-types';
import convertThemeToStix from './theme-converter';
import { ENTITY_TYPE_THEME } from '../../schema/internalObject';
import { DASHBOARD_COLORS_FEATURE_FLAG } from '../../config/conf';

const THEME_DEFINITION: ModuleDefinition<StoreEntityTheme, StixTheme> = {
  type: {
    id: 'theme',
    name: ENTITY_TYPE_THEME,
    category: ABSTRACT_INTERNAL_OBJECT,
    aliased: false,
  },
  identifier: {
    definition: {
      [ENTITY_TYPE_THEME]: () => uuidv4(),
    },
  },
  attributes: [
    { name: 'name', label: 'Name', type: 'string', format: 'short', mandatoryType: 'external', editDefault: false, multiple: false, upsert: false, isFilterable: true },
    { name: 'theme_background', label: 'Theme background', type: 'string', format: 'short', mandatoryType: 'external', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'theme_paper', label: 'Theme paper', type: 'string', format: 'short', mandatoryType: 'external', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'theme_nav', label: 'Theme nav', type: 'string', format: 'short', mandatoryType: 'external', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'theme_primary', label: 'Theme primary', type: 'string', format: 'short', mandatoryType: 'external', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'theme_secondary', label: 'Theme secondary', type: 'string', format: 'short', mandatoryType: 'external', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'theme_accent', label: 'Theme accent', type: 'string', format: 'short', mandatoryType: 'external', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'theme_logo', label: 'Theme logo', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'theme_logo_collapsed', label: 'Theme logo collapsed', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'theme_logo_login', label: 'Theme logo login', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'theme_text_color', label: 'Theme text color', type: 'string', format: 'short', mandatoryType: 'external', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'built_in', label: 'Built-in', type: 'boolean', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'theme_login_aside_color', label: 'Theme login aside color', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'theme_login_aside_gradient_start', label: 'Theme login aside gradient start', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'theme_login_aside_gradient_end', label: 'Theme login aside gradient end', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'theme_login_aside_image', label: 'Theme login aside image', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    // TAS-1466 US.7: default chart palette and gradient of the dashboards for the users of this theme, as JSON
    { name: 'theme_chart_palette', label: 'Theme chart palette', type: 'string', format: 'text', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag: DASHBOARD_COLORS_FEATURE_FLAG },
    { name: 'theme_chart_gradient', label: 'Theme chart gradient', type: 'string', format: 'text', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag: DASHBOARD_COLORS_FEATURE_FLAG },
  ],
  relations: [],
  representative: (stix: StixTheme) => {
    return stix.name;
  },
  converter_2_1: convertThemeToStix,
};

registerDefinition(THEME_DEFINITION);

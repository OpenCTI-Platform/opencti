import { v4 as uuidv4 } from 'uuid';
import { ENTITY_TYPE_COLOR_PALETTE, type StixColorPalette, type StoreEntityColorPalette } from './colorPalette-types';
import { type ModuleDefinition, registerDefinition } from '../../schema/module';
import { ABSTRACT_INTERNAL_OBJECT } from '../../schema/general';
import { createdAt, creators, updatedAt } from '../../schema/attribute-definition';
import { convertColorPaletteToStix } from './colorPalette-converter';
import { DASHBOARD_COLORS_FEATURE_FLAG } from '../../config/conf';

const COLOR_PALETTE_DEFINITION: ModuleDefinition<StoreEntityColorPalette, StixColorPalette> = {
  type: {
    id: 'colorPalette',
    name: ENTITY_TYPE_COLOR_PALETTE,
    category: ABSTRACT_INTERNAL_OBJECT,
    aliased: false,
  },
  identifier: {
    definition: {
      [ENTITY_TYPE_COLOR_PALETTE]: () => uuidv4(),
    },
  },
  attributes: [
    creators,
    createdAt,
    updatedAt,
    { name: 'name', label: 'Name', type: 'string', format: 'short', mandatoryType: 'external', editDefault: false, multiple: false, upsert: false, isFilterable: true, featureFlag: DASHBOARD_COLORS_FEATURE_FLAG },
    { name: 'description', label: 'Description', type: 'string', format: 'text', mandatoryType: 'customizable', editDefault: false, multiple: false, upsert: false, isFilterable: true, featureFlag: DASHBOARD_COLORS_FEATURE_FLAG },
    { name: 'colors', label: 'Colors', type: 'string', format: 'short', mandatoryType: 'external', editDefault: false, multiple: true, upsert: false, isFilterable: false, featureFlag: DASHBOARD_COLORS_FEATURE_FLAG },
  ],
  relations: [],
  representative: (stix: StixColorPalette) => stix.name,
  converter_2_1: convertColorPaletteToStix,
};

registerDefinition(COLOR_PALETTE_DEFINITION);

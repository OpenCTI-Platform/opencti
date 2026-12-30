import { logApp, logMigration } from '../../config/conf';
import { elReplace } from '../../database/engine';
import { fullEntitiesList } from '../../database/middleware-loader';
import { FilterMode, FilterOperator } from '../../generated/graphql';
import type { BasicStoreEntity } from '../../types/store';
import type { AuthContext } from '../../types/user';
import { SYSTEM_USER } from '../../utils/access';
import { BUILT_IN_THEME_STANDARD_IDS } from '../theme/theme-constants';
import { ENTITY_TYPE_THEME } from '../../schema/internalObject';
import { BUILT_IN_FINTEL_TEMPLATES } from '../fintelTemplate/fintelTemplate-constants';
import { ENTITY_TYPE_FINTEL_TEMPLATE } from '../fintelTemplate/fintelTemplate-types';
import { BUILT_IN_EMAIL_TEMPLATE_STANDARD_IDS } from '../emailTemplate/emailTemplate-constants';
import { ENTITY_TYPE_EMAIL_TEMPLATE } from '../emailTemplate/emailTemplate-types';

const message = '[MIGRATION] Config preset standard ids';

type StoreEntityWithName = BasicStoreEntity & { name?: string; built_in?: boolean; settings_types?: string[] };

interface BuiltInStandardId {
  // How the built-in is called in the logs
  label: string;
  name: string;
  standardId: string;
  // Tells the built-in apart from a user entity of the same name
  matches: (entity: StoreEntityWithName) => boolean;
}

interface BuiltInStandardIdsStep {
  entityType: string;
  builtIns: BuiltInStandardId[];
}

const oldestFirst = (a: StoreEntityWithName, b: StoreEntityWithName) => String(a.created_at ?? '').localeCompare(String(b.created_at ?? ''));

// Gives each built-in of a type its fixed standard id. Found by its name: a renamed or deleted built-in is skipped with a warning,
// the oldest one is kept when several entities match, and a fixed id already held by an entity, renamed or not, is left as is
export const migrateBuiltInStandardIds = async (context: AuthContext, { entityType, builtIns }: BuiltInStandardIdsStep) => {
  const filters = {
    mode: FilterMode.Or,
    filters: [
      { key: ['name'], values: [...new Set(builtIns.map(({ name }) => name))], operator: FilterOperator.Eq },
      { key: ['standard_id'], values: builtIns.map(({ standardId }) => standardId), operator: FilterOperator.Eq },
    ],
    filterGroups: [],
  };
  const entities = await fullEntitiesList<StoreEntityWithName>(context, SYSTEM_USER, [entityType], { filters });
  const fixedIds = new Set<string>(entities.map(({ standard_id }) => standard_id));
  for (let index = 0; index < builtIns.length; index += 1) {
    const { label, name, standardId, matches } = builtIns[index];
    const [builtIn] = entities.filter((entity) => entity.name === name && matches(entity)).sort(oldestFirst);
    if (fixedIds.has(standardId)) {
      logMigration.info(`${message} > ${label} already has its fixed standard id`);
    } else if (!builtIn) {
      logApp.warn(`${message} > ${label} not found, skipped`);
    } else {
      // standard_id is not updatable through updateAttribute (update: false): write the document directly.
      await elReplace(context, builtIn._index, builtIn.internal_id, { doc: { standard_id: standardId } });
      fixedIds.add(standardId);
      logMigration.info(`${message} > ${label} standard id updated`);
    }
  }
};

const themesStep: BuiltInStandardIdsStep = {
  entityType: ENTITY_TYPE_THEME,
  builtIns: Object.entries(BUILT_IN_THEME_STANDARD_IDS).map(([name, standardId]) => ({
    label: `${name} built-in theme`,
    name,
    standardId,
    matches: (theme) => theme.built_in === true,
  })),
};

const fintelTemplatesStep: BuiltInStandardIdsStep = {
  entityType: ENTITY_TYPE_FINTEL_TEMPLATE,
  builtIns: BUILT_IN_FINTEL_TEMPLATES.map(({ name, settingsType, standardId }) => ({
    label: `${name} (${settingsType}) built-in fintel template`,
    name,
    standardId,
    matches: (template) => template.settings_types?.[0] === settingsType,
  })),
};

const emailTemplatesStep: BuiltInStandardIdsStep = {
  entityType: ENTITY_TYPE_EMAIL_TEMPLATE,
  builtIns: Object.entries(BUILT_IN_EMAIL_TEMPLATE_STANDARD_IDS).map(([name, standardId]) => ({
    label: `${name} built-in email template`,
    name,
    standardId,
    matches: () => true,
  })),
};

// Called by the migration 1797237481688-config-preset-built-in-standard-ids: a type added later needs its own migration
export const migrateStandardIdsForConfigPreset = async (context: AuthContext) => {
  const startTime = Date.now();
  logMigration.info(`${message} > started`);
  await migrateBuiltInStandardIds(context, themesStep);
  await migrateBuiltInStandardIds(context, fintelTemplatesStep);
  await migrateBuiltInStandardIds(context, emailTemplatesStep);
  logMigration.info(`${message} > done in ${Date.now() - startTime} ms`);
};

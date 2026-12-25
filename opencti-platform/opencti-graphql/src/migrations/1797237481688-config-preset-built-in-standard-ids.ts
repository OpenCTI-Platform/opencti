import { migrateStandardIdsForConfigPreset } from '../modules/configPreset/configPreset-migration';
import { executionContext } from '../utils/access';

export const up = async (next: (error?: Error) => void) => {
  const context = executionContext('migration');
  await migrateStandardIdsForConfigPreset(context);
  next();
};

export const down = async (next: (error?: Error) => void) => {
  next();
};

import { logMigration } from '../config/conf';
import { executionContext } from '../utils/access';
import { createCapabilities } from '../database/data-initialization';
import { HUNT_CAPABILITY } from '../schema/capabilities';

const message = '[MIGRATION] Add the capabilities to hunt on security platforms';

// Granted to no role on purpose: an administrator decides who can query the security platforms.
export const up = async (next: (error?: Error) => void) => {
  logMigration.info(`${message} > started`);
  const context = executionContext('migration');
  await createCapabilities(context, [HUNT_CAPABILITY], 'KNOWLEDGE_');
  logMigration.info(`${message} > done`);
  next();
};

export const down = async (next: (error?: Error) => void) => {
  next();
};

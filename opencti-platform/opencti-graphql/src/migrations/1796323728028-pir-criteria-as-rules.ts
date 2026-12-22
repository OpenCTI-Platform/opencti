import { logMigration } from '../config/conf';
import { migratePirCriteriaAsRules, migratePirRescanAfterUpgrade } from '../modules/pir/pir-migration';
import { executionContext, SYSTEM_USER } from '../utils/access';

const message = '[MIGRATION] PIR criteria as rules';

/**
 * Migrate the PIRs: criteria { filters, weight } become named criteria made of one relationship rule, and the
 * explanations of the in-pir relationships, copies of the criteria, become criterion ids. Then every PIR gets a
 * pending scan from the Elasticsearch state, and its queues are purged.
 *
 * @param next Called once the migration is done.
 */
export const up = async (next: () => void) => {
  const startTime = Date.now();
  logMigration.info(`${message} > started`);
  const context = executionContext('migration');
  const {
    pirs,
    skipped,
    flags,
    dropped,
  } = await migratePirCriteriaAsRules(context, SYSTEM_USER);
  const rescanned = await migratePirRescanAfterUpgrade(context, SYSTEM_USER);
  logMigration.info(`${message} > done in ${Date.now() - startTime} ms, ${pirs} PIRs migrated, ${skipped} skipped, ${flags} flags rewritten, ${dropped} explanations dropped, ${rescanned} PIRs set to be scanned`);
  next();
};

/**
 * Nothing to undo: the previous version cannot read the criteria as rules.
 *
 * @param next Called at once.
 */
export const down = async (next: () => void) => {
  next();
};

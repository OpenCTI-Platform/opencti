import { logApp } from '../../config/conf';
import { getEntitiesListFromCache } from '../../database/cache';
import { pushAll } from '../../utils/arrayUtil';
import { executionContext, SYSTEM_USER } from '../../utils/access';
import { type BasicStoreEntityPlaybook, ENTITY_TYPE_PLAYBOOK } from './playbook-types';

const LARGE_LOAD_WARNING_THRESHOLD = 10000;
const PLAYBOOK_NAME_LOOKUP_TIMEOUT = 1000;

const readPlaybookName = async (playbookId: string): Promise<string | undefined> => {
  try {
    const playbooks = await getEntitiesListFromCache<BasicStoreEntityPlaybook>(executionContext('playbook_manager'), SYSTEM_USER, ENTITY_TYPE_PLAYBOOK);
    return playbooks.find((playbook) => playbook.id === playbookId)?.name;
  } catch (_) {
    return undefined;
  }
};

// Only used to make a warning readable, so it must neither fail nor hold the step while the cache reloads
export const findPlaybookName = async (playbookId: string): Promise<string | undefined> => {
  let timeout: ReturnType<typeof setTimeout> | undefined;
  const giveUp = new Promise<undefined>((resolve) => {
    timeout = setTimeout(() => resolve(undefined), PLAYBOOK_NAME_LOOKUP_TIMEOUT);
  });
  return Promise.race([readPlaybookName(playbookId), giveUp]).finally(() => clearTimeout(timeout));
};

/**
 * Warns, at most once per step execution, that the step loads a large number of elements.
 * To be called before the load: if it exhausts the memory, this is the only trace of the step behind it.
 */
export const createLargeLoadWarning = (step: { playbookId: string; executionId: string; stepId: string; stepName: string }) => {
  let warned = false;
  return async (elementsCount: number) => {
    if (warned || elementsCount <= LARGE_LOAD_WARNING_THRESHOLD) return;
    warned = true;
    const { playbookId, executionId, stepId, stepName } = step;
    logApp.warn('[OPENCTI-MODULE] Playbook step is loading a large number of elements', {
      manager: 'PLAYBOOK_MANAGER',
      playbookId,
      playbook_name: await findPlaybookName(playbookId),
      executionId,
      stepId,
      step_name: stepName,
      elements_count: elementsCount,
    });
  };
};

// Page callback collecting a full list, warning as soon as the listing becomes large
export const collectWithLargeLoadWarning = <T>(elements: T[], warnOnLargeLoad: (count: number) => Promise<void>) => {
  return async (page: T[]) => {
    pushAll(elements, page);
    await warnOnLargeLoad(elements.length);
  };
};

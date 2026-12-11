import { getEntityFromCache } from '../database/cache';
import { ENTITY_TYPE_SETTINGS } from '../schema/internalObject';
import {
  authenticateUserFromRequest,
  extractTokenFromBearer,
  isLocalPasswordSession,
  isPasswordExpired,
  userWithOrigin,
  batchCreator,
  batchCreators,
  batchRolesForUsers,
  batchUserEffectiveConfidenceLevel,
  batchUserTokens,
} from '../domain/user';
import { isNotEmptyField } from '../database/utils';
import { logApp } from '../config/conf';
import { batchLoader } from '../database/middleware';
import { batchInternalRels, batchMarkingDefinitions } from '../domain/stixCoreObject';
import { elBatchIds, elBatchIdsWithRelCount } from '../database/engine';
import { batchStixDomainObjects } from '../domain/stixDomainObject';
import { batchFileMarkingDefinitions, batchFileWorks } from '../domain/file';
import { batchGlobalStatusesByType, batchRequestAccessStatusesByType } from '../domain/status';
import { batchEntitySettingsByType } from '../modules/entitySetting/entitySetting-domain';
import { batchIsSubAttackPattern } from '../domain/attackPattern';
import { executionContext, isBypassUser, isUserInPlatformOrganization, SYSTEM_USER } from '../utils/access';
import { getEnterpriseEditionInfo, IS_LTS_PLATFORM } from '../modules/settings/licensing';
import { batchContextDataForLog } from '../database/data-changes';

export const computeLoaders = (executeContext, user) => {
  // Generic loaders
  return {
    relsBatchLoader: batchLoader(batchInternalRels, executeContext, user),
    creatorsBatchLoader: batchLoader(batchCreators, executeContext, user),
    creatorBatchLoader: batchLoader(batchCreator, executeContext, user),
    idsBatchLoader: batchLoader(elBatchIds, executeContext, user),
    idsBatchLoaderWithCount: batchLoader(elBatchIdsWithRelCount, executeContext, user),
    markingsBatchLoader: batchLoader(batchMarkingDefinitions, executeContext, user),
    // Specific loaders
    domainsBatchLoader: batchLoader(batchStixDomainObjects, executeContext, user), // Could be change to use idsBatchLoader?
    userRolesBatchLoader: batchLoader(batchRolesForUsers, executeContext, user),
    logContextDataBatchLoader: batchLoader(batchContextDataForLog, executeContext, user),
    tokenBatchLoader: batchLoader(batchUserTokens, executeContext, user),
    userEffectiveConfidenceBatchLoader: batchLoader(batchUserEffectiveConfidenceLevel, executeContext, user),
    fileMarkingsBatchLoader: batchLoader(batchFileMarkingDefinitions, executeContext, user),
    fileWorksBatchLoader: batchLoader(batchFileWorks, executeContext, user),
    globalStatusBatchLoader: batchLoader(batchGlobalStatusesByType, executeContext, user),
    requestAccessStatusBatchLoader: batchLoader(batchRequestAccessStatusesByType, executeContext, user),
    entitySettingsBatchLoader: batchLoader(batchEntitySettingsByType, executeContext, user),
    isSubAttachPatternBatchLoader: batchLoader(batchIsSubAttackPattern, executeContext, user),
  };
};

const createRequestAbortSignal = (req, res) => {
  const abortController = new AbortController();
  const abort = () => {
    if (!abortController.signal.aborted) {
      abortController.abort();
    }
  };
  if (req.once) {
    req.once('aborted', abort);
  }
  if (res.once) {
    res.once('close', () => {
    // `close` is emitted for both success and disconnect; only abort on disconnect.
      if (!res.writableEnded) {
        abort();
      }
    });
  }
  return abortController.signal;
};

export const GRAPHQL_CONTEXT_NAME = 'api';

export const createAuthenticatedContext = async (req, res, contextName) => {
  const executeContext = executionContext(contextName);
  const requestAbortSignal = createRequestAbortSignal(req, res);
  executeContext.req = req;
  executeContext.res = res;
  executeContext.requestAbortSignal = requestAbortSignal;
  const settings = await getEntityFromCache(executeContext, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  executeContext.otp_mandatory = settings?.otp_mandatory ?? false; // Null check fixes 500 error on platform theme selection
  executeContext.workId = req.headers['opencti-work-id']; // Api call comes from a worker processing
  executeContext.draft_context = req.headers['opencti-draft-id']; // Api call is to be made is specific draft context
  executeContext.eventId = req.headers['opencti-event-id']; // Api call is due to listening event
  executeContext.previousStandard = req.headers['previous-standard']; // Previous standard id
  // region handle user
  try {
    const user = await authenticateUserFromRequest(executeContext, req);
    // A forced password change only concerns a session-backed local password, never a bearer token.
    const userWithSession = isNotEmptyField(req.session?.user) && !extractTokenFromBearer(req.headers.authorization);
    const passwordChangeRequired = !!user && userWithSession && isPasswordExpired(user, { localPassword: isLocalPasswordSession(req.session) });
    executeContext.password_change_required = passwordChangeRequired;
    // Only the GraphQL API keeps such a session alive (to serve meEdit/logout); every other entry point is refused.
    const refusedUntilPasswordChange = passwordChangeRequired && contextName !== GRAPHQL_CONTEXT_NAME;
    if (user && !refusedUntilPasswordChange) {
      if (!Object.keys(req.headers).some((k) => k === 'opencti-draft-id')) {
        executeContext.draft_context = user.draft_context;
      }
      executeContext.user = userWithOrigin(req, user);
      // If full sync needs to be done : used only by bypass user (worker)
      executeContext.synchronizedUpsert = user.origin?.synchronized_upsert === true || (req.headers['synchronized-upsert'] === 'true' && isBypassUser(user));
      executeContext.user_otp_validated = true;
      executeContext.user_with_session = userWithSession;
      if (executeContext.user_with_session) {
        executeContext.user_otp_validated = req.session?.user.otp_validated ?? false;
      }
      executeContext.user_inside_platform_organization = isUserInPlatformOrganization(user, settings);
      const licenseInfo = getEnterpriseEditionInfo(settings);
      executeContext.blocked_for_lts_validation = IS_LTS_PLATFORM && !licenseInfo.license_validated;
    }
  } catch (error) {
    logApp.error('Fail to authenticate the user in graphql context hook', { cause: error });
  }
  // endregion
  // Return with batch loaders
  executeContext.changeDraftContext = (draftId) => {
    executeContext.draft_context = draftId;
  };
  executeContext.batch = computeLoaders(executeContext, executeContext.user);
  return executeContext;
};

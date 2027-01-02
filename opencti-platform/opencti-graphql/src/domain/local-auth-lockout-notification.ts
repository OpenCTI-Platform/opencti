// -- Local authentication lockout: the email to the administrators --
// When the final action locks an existing account, the administrators who can unlock it get an email.
// An unknown email never sends anything: there is no account to unlock.

import { v4 as uuid } from 'uuid';
import conf, { logApp } from '../config/conf';
import { getEntitiesListFromCache, getEntityFromCache } from '../database/cache';
import { LOCKED_USER_EMAIL_TEMPLATE_INPUT } from '../database/locked-user-email-template-input';
import {
  LOCAL_AUTH_LOCK_EMAIL_CLAIM_MS,
  redisClaimLocalAuthLockEmail,
  redisConfirmLocalAuthLockEmail,
  redisReleaseLocalAuthLockEmail,
  redisRenewLocalAuthLockEmail,
} from '../database/redis';
import { isNotEmptyField, wait } from '../database/utils';
import { isEnterpriseEditionFromSettings } from '../enterprise-edition/ee';
import { ENTITY_TYPE_SETTINGS } from '../schema/internalObject';
import { findLockedUserEmailTemplate } from '../modules/emailTemplate/emailTemplate-locked-user';
import { type EmailTemplateContent, sendEmailTemplateToRecipient } from '../modules/emailTemplate/emailTemplate-send';
import type { BasicStoreEntityOrganization } from '../modules/organization/organization-types';
import { ENTITY_TYPE_USER } from '../modules/user/user-types';
import { buildLocalAuthLockEmailData, type LocalAuthLock } from './local-auth-lockout-email-data';
import type { BasicStoreSettings } from '../types/settings';
import type { AuthContext, AuthUser } from '../types/user';
import { isServiceAccountUser, isUserAccountActive, isUserHasCapability, SETTINGS_SETACCESSES, SYSTEM_USER } from '../utils/access';

// Same limit as the other emails sent to every administrator
const MAX_RECIPIENTS: number = conf.get('smtp:email_max_cc_size') || 500;
// An attacker can lock an account again as soon as its temporary lock ends: the administrators get at most one email
// per account and per hour. Every lock is still published in the activity
export const LOCK_EMAIL_COOLDOWN_MS = 60 * 60 * 1000;

type LockRecipientsOptions = { withOrganizationAdmins: boolean; maxRecipients: number };

// Only an active account (neither expired nor with another status) with an email, never a service account.
// The locked user is left out: the email asks the administrators to check the lock, and to unlock the account if needed
const canReceiveLockEmail = (user: AuthUser, lockedUser: AuthUser) => user.id !== lockedUser.id
  && isUserAccountActive(user)
  && !isServiceAccountUser(user)
  && isNotEmptyField(user.user_email);

// The administrators of the accesses (SETTINGS_SETACCESSES, or BYPASS) can unlock any account. With the organization segregation,
// the administrators of an organization of the locked user can unlock it too: they come after the administrators of the accesses,
// so that the limit never leaves those out
export const selectLocalAuthLockRecipients = (platformUsers: AuthUser[], lockedUser: AuthUser, options: LockRecipientsOptions) => {
  const { withOrganizationAdmins, maxRecipients } = options;
  const candidates = platformUsers.filter((user) => canReceiveLockEmail(user, lockedUser));
  const accessAdministrators = candidates.filter((user) => isUserHasCapability(user, SETTINGS_SETACCESSES));
  const lockedUserOrganizationIds = new Set((lockedUser.organizations ?? []).map((organization) => organization.internal_id));
  const organizationAdministrators = withOrganizationAdmins
    ? candidates.filter((user) => !accessAdministrators.includes(user)
      && (user.administrated_organizations ?? []).some((organization) => lockedUserOrganizationIds.has(organization.internal_id)))
    : [];
  const recipients = [...accessAdministrators, ...organizationAdministrators];
  if (recipients.length > maxRecipients) {
    logApp.warn(`Local authentication lockout: too many administrators to tell about a lock, only the first ${maxRecipients} get the email`, {
      locked_user_id: lockedUser.id,
      recipients: recipients.length,
    });
    return recipients.slice(0, maxRecipients);
  }
  return recipients;
};

// The organization segregation is enabled when the settings hold a platform organization
export const loadLocalAuthLockRecipients = async (context: AuthContext, lockedUser: AuthUser) => {
  const settings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  const platformUsers = await getEntitiesListFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  return selectLocalAuthLockRecipients(platformUsers, lockedUser, {
    withOrganizationAdmins: isNotEmptyField(settings.platform_organization),
    maxRecipients: MAX_RECIPIENTS,
  });
};

// The built-in template, as the administrators edited it. Once deleted, the email still goes with its default content
// until the next startup creates it again: a security alert must never be lost silently.
// The email templates are an Enterprise Edition feature: on CE, the default content, even when the template was edited
// before the platform went back to CE, as its administrators can no longer see nor edit it
export const loadLocalAuthLockEmailTemplate = async (context: AuthContext, settings: BasicStoreSettings): Promise<EmailTemplateContent> => {
  if (!isEnterpriseEditionFromSettings(settings)) {
    return LOCKED_USER_EMAIL_TEMPLATE_INPUT;
  }
  const template = await findLockedUserEmailTemplate(context);
  if (template) {
    return template;
  }
  logApp.warn('Local authentication lockout: the built-in template for the locked users cannot be found, the email is sent with its default content', {
    template_name: LOCKED_USER_EMAIL_TEMPLATE_INPUT.name,
  });
  return LOCKED_USER_EMAIL_TEMPLATE_INPUT;
};

// One email per administrator, rendered for its recipient, never with an API token. Sent one after the other,
// as each send opens its own SMTP connection.
// A recipient whose email fails never stops the others. The failures are logged once, after the last send, as a warning:
// the SMTP server is an external dependency, and a down server must not log one error per administrator
// Stops once the claim of this send is no longer held. Every administrator who got the email is added to emailedIds,
// and the ones already there are skipped. Returns false when it stopped before the last administrator
const sendLockEmailsToAdministrators = async (
  context: AuthContext,
  lockedUser: AuthUser,
  lock: LocalAuthLock,
  emailedIds: Set<string>,
  isClaimHeld: () => boolean,
): Promise<boolean> => {
  const recipients = await loadLocalAuthLockRecipients(context, lockedUser);
  if (recipients.length === 0) {
    logApp.warn('Local authentication lockout: no administrator can get the email of a lock', { locked_user_id: lockedUser.id });
    return true;
  }
  const settings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  const template = await loadLocalAuthLockEmailTemplate(context, settings);
  const lockedUserData = buildLocalAuthLockEmailData(lockedUser, lock);
  const failedRecipientIds: string[] = [];
  let firstError: unknown;
  let completed = true;
  for (const recipient of recipients.filter(({ id }) => !emailedIds.has(id))) {
    if (!isClaimHeld()) {
      logApp.warn('Local authentication lockout: the claim of a lock email is lost, its send is stopped', { locked_user_id: lockedUser.id });
      completed = false;
      break;
    }
    try {
      // The user cache resolves the organizations of each user, with their name
      const organizations = recipient.organizations as BasicStoreEntityOrganization[];
      await sendEmailTemplateToRecipient(template, { ...recipient, organizations }, { platformUrl: settings.platform_url, category: 'local-auth-lock', lockedUserData });
      emailedIds.add(recipient.id);
    } catch (error) {
      failedRecipientIds.push(recipient.id);
      firstError ??= error;
    }
  }
  if (failedRecipientIds.length > 0) {
    logApp.warn('Local authentication lockout: the email of a lock cannot be sent to some administrators', {
      cause: firstError,
      locked_user_id: lockedUser.id,
      failed_recipient_ids: failedRecipientIds,
      errors_count: failedRecipientIds.length,
      total_count: recipients.length,
    });
  }
  return completed;
};

// The locks of this node are emailed one after the other: many locks at once never open many SMTP connections at once
let lockEmailsQueue: Promise<void> = Promise.resolve();

// Claims and sends the emails of a lock, after the locks queued before it. Returns the time to wait before trying again
// while another send for this account has not ended yet or when the claim of this send expired,
// 0 once the emails of this lock are sent or skipped
const claimAndSendLockEmails = (
  context: AuthContext,
  lockedUser: AuthUser,
  lock: LocalAuthLock,
  emailHash: string,
  emailedIds: Set<string>,
): Promise<number> => {
  const sends = lockEmailsQueue.then(async () => {
    const claimToken = uuid();
    // Counted from before each Redis call, so that it never ends after the claim in Redis
    let claimedUntil = Date.now() + LOCAL_AUTH_LOCK_EMAIL_CLAIM_MS;
    let claimCleared = false;
    const { claimed, pendingMs } = await redisClaimLocalAuthLockEmail(emailHash, claimToken);
    if (!claimed) {
      if (pendingMs === 0) {
        logApp.debug('Local authentication lockout: the administrators already got an email for this account within the cooldown', { locked_user_id: lockedUser.id });
      }
      return pendingMs;
    }
    // Renewed while sending, so that a slow send never loses its claim and the administrators never get the email twice
    const renewal = setInterval(() => {
      const renewedAt = Date.now();
      redisRenewLocalAuthLockEmail(emailHash, claimToken).then((renewed) => {
        if (renewed) {
          claimedUntil = renewedAt + LOCAL_AUTH_LOCK_EMAIL_CLAIM_MS;
        } else if (Date.now() < claimedUntil) {
          // Gone before its end: the lockout of this account was cleared, the other emails are no longer needed
          claimCleared = true;
        }
      }).catch((error) => {
        logApp.warn('Local authentication lockout: the claim of a lock email cannot be renewed', { cause: error, locked_user_id: lockedUser.id });
      });
    }, LOCAL_AUTH_LOCK_EMAIL_CLAIM_MS / 3);
    const isClaimHeld = () => !claimCleared && Date.now() < claimedUntil;
    let completed: boolean;
    try {
      completed = await sendLockEmailsToAdministrators(context, lockedUser, lock, emailedIds, isClaimHeld);
    } catch (error) {
      await redisReleaseLocalAuthLockEmail(emailHash, claimToken);
      throw error;
    } finally {
      clearInterval(renewal);
    }
    // The claim expired before the last email: try again, unless another node sends them now
    if (!completed && !claimCleared) {
      await redisReleaseLocalAuthLockEmail(emailHash, claimToken);
      return 1;
    }
    // Only an email that reached an administrator starts the cooldown
    if (emailedIds.size > 0) {
      await redisConfirmLocalAuthLockEmail(emailHash, claimToken, LOCK_EMAIL_COOLDOWN_MS);
    } else {
      await redisReleaseLocalAuthLockEmail(emailHash, claimToken);
    }
    return 0;
  });
  // A failed lock never stops the next ones: its caller logs it
  lockEmailsQueue = sends.then(() => undefined, () => undefined);
  return sends;
};

// Emails the administrators about a lock, unless they got an email for this account (emailHash, the key of its lockout)
// within the cooldown. While another send for this account is running, waits for its end: if its node died, this lock sends the email.
// Ends once the emails of this lock are sent or skipped
export const sendLocalAuthLockEmails = async (context: AuthContext, lockedUser: AuthUser, lock: LocalAuthLock, emailHash: string): Promise<void> => {
  const emailedIds = new Set<string>();
  let pendingMs = await claimAndSendLockEmails(context, lockedUser, lock, emailHash, emailedIds);
  while (pendingMs > 0) {
    await wait(pendingMs);
    pendingMs = await claimAndSendLockEmails(context, lockedUser, lock, emailHash, emailedIds);
  }
};

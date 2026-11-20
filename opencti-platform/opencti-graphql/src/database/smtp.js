import nodemailer from 'nodemailer';
import conf, { booleanConf, logApp, TLS_REJECT_UNAUTHORIZED } from '../config/conf';
import { meterManager } from '../config/tracing';
import { getEntityFromCache } from './cache';
import { ENTITY_TYPE_SETTINGS } from '../schema/internalObject';
import { executionContext, SYSTEM_USER } from '../utils/access';
import { isEmptyField } from './utils';

const SMTP_FORCED_EMAIL = conf.get('smtp:forced_sender_email');
export const ALLOW_EMAIL_REWRITE = isEmptyField(SMTP_FORCED_EMAIL);
const USE_SSL = booleanConf('smtp:use_ssl', false);
const REJECT_UNAUTHORIZED = booleanConf('smtp:reject_unauthorized', TLS_REJECT_UNAUTHORIZED);
const SMTP_ENABLE = booleanConf('smtp:enabled', true);
const REQUIRE_TLS = booleanConf('smtp:require_tls', TLS_REJECT_UNAUTHORIZED);
const HAS_CREDENTIALS = conf.get('smtp:username')?.length > 0;

const smtpOptions = {
  host: conf.get('smtp:hostname') || 'localhost',
  port: conf.get('smtp:port') || 25,
  secure: USE_SSL,
  tls: {
    rejectUnauthorized: REJECT_UNAUTHORIZED,
    maxVersion: conf.get('smtp:tls_max_version'),
    minVersion: conf.get('smtp:tls_min_version'),
    ciphers: conf.get('smtp:tls_ciphers'),
  },
};

if (HAS_CREDENTIALS) {
  smtpOptions.auth = {
    user: conf.get('smtp:username'),
    pass: conf.get('smtp:password') || '',
  };
  // Without implicit TLS, nodemailer only upgrades with STARTTLS when the server offers it,
  // so a network attacker can strip it and read the credentials: requireTLS fails instead.
  if (!USE_SSL) {
    smtpOptions.requireTLS = REQUIRE_TLS;
  }
}

const SMTP_TRANSPORT_SELECTORS = {
  url: undefined,
  pool: false,
  sendmail: false,
  streamTransport: false,
  jsonTransport: false,
  SES: undefined,
};

export const transporter = nodemailer.createTransport({ ...smtpOptions, ...SMTP_TRANSPORT_SELECTORS });

export const smtpConfiguredEmail = (settings) => {
  return ALLOW_EMAIL_REWRITE ? settings.platform_email : SMTP_FORCED_EMAIL;
};

export const smtpComputeFrom = async (from) => {
  const context = executionContext('smtp');
  const settings = await getEntityFromCache(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  const smtp_from = from ?? settings.platform_title;
  const stmp_email = smtpConfiguredEmail(settings);
  return `${smtp_from} <${stmp_email}>`;
};

/**
 * Warns at startup when the SMTP credentials can be read on the network.
 */
export const checkSmtpSecurity = () => {
  if (!SMTP_ENABLE || !HAS_CREDENTIALS) {
    return;
  }
  if (!USE_SSL && !REQUIRE_TLS) {
    logApp.warn('[OPENCTI] SMTP credentials may be sent over an unencrypted connection: STARTTLS is not required (smtp:require_tls=false). '
      + 'It will be required by default in an upcoming version: set SMTP__REQUIRE_TLS=true to opt in now.');
  } else if (!REJECT_UNAUTHORIZED) {
    logApp.warn('[OPENCTI] SMTP server certificate is not verified (smtp:reject_unauthorized=false): an attacker on the network can impersonate the server and read the credentials despite TLS.');
  }
};

export const smtpIsAlive = async () => {
  if (SMTP_ENABLE) {
    try {
      await transporter.verify();
    } catch (err) {
      // With requireTLS, a server that does not upgrade the connection with STARTTLS fails here
      logApp.warn('SMTP seems down, email notification may not work', { cause: err });
    }
  }
  return true;
};

export const sendMail = async (args, meterMetadata) => {
  if (SMTP_ENABLE) {
    const { from, to, bcc, subject, html, attachments } = args;
    await transporter.sendMail({ from, to, bcc, subject, html, attachments });
    meterManager.emailSent(meterMetadata);
  }
};

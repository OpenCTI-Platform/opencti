import { DEFAULT_EMAIL_TEMPLATE_INPUT } from '../../database/default-email-template-input';
import { LOCKED_USER_EMAIL_TEMPLATE_INPUT } from '../../database/locked-user-email-template-input';

// Fixed standard ids of the built-in email templates, identical on every platform so that a configuration bundle
// can reference them. Frozen values of idGenFromData(ENTITY_TYPE_EMAIL_TEMPLATE, { name }): never change them.
// Other templates keep a random standard id (emailTemplate.ts identifier).
export const BUILT_IN_EMAIL_TEMPLATE_STANDARD_IDS: Record<string, string> = {
  [DEFAULT_EMAIL_TEMPLATE_INPUT.name]: 'emailtemplate--92696eab-5952-5437-9b44-23fd3b34f893',
  [LOCKED_USER_EMAIL_TEMPLATE_INPUT.name]: 'emailtemplate--f47454e7-43b4-52a1-b530-da0ae1ee73b1',
};

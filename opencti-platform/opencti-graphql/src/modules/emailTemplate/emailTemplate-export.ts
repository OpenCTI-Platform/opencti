/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { emailTemplateImportSchema } from './emailTemplate-import-schema';
import type { BasicStoreEntityEmailTemplate } from './emailTemplate-types';

// The fields of an email template in the configuration: the ones the import accepts, so the import takes the export back as is
const EMAIL_TEMPLATE_EXPORT_FIELDS = emailTemplateImportSchema.keyof().options;

// An email template in the import format. A template without description exports an empty one: the import clears the description of the template it
// overwrites with an empty value (an absent one leaves it), so the export imports back as is
export const exportEmailTemplate = (emailTemplate: BasicStoreEntityEmailTemplate) => {
  return Object.fromEntries(EMAIL_TEMPLATE_EXPORT_FIELDS.map((field) => [field, emailTemplate[field] ?? '']));
};

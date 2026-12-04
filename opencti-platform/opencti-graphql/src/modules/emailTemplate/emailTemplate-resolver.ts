/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import type { Resolvers } from '../../generated/graphql';
import { findById, findEmailTemplatePaginated, sendTestEmail, addEmailTemplate, deleteEmailTemplate, fieldPatchEmailTemplate } from './emailTemplate-domain';

const emailTemplateResolver: Resolvers = {
  Query: {
    emailTemplate: (_, { id }, context) => findById(context, context.user, id),
    emailTemplates: (_, args, context) => findEmailTemplatePaginated(context, context.user, args),
  },
  EmailTemplate: {},
  Mutation: {
    emailTemplateAdd: (_, { input }, context) => {
      return addEmailTemplate(context, context.user, input);
    },
    emailTemplateDelete: (_, { id }, context) => {
      return deleteEmailTemplate(context, context.user, id);
    },
    emailTemplateFieldPatch: (_, { id, input }, context) => {
      return fieldPatchEmailTemplate(context, context.user, id, input);
    },
    emailTemplateTestSend: (_, { id }, context) => {
      return sendTestEmail(context, context.user, id);
    },
  },
};

export default emailTemplateResolver;

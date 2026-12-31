/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { registerGraphqlSchema } from '../../graphql/schema';
import emailTemplateTypeDefs from './emailTemplate.graphql';
import emailTemplateResolvers from './emailTemplate-resolver';

registerGraphqlSchema({
  schema: emailTemplateTypeDefs,
  resolver: emailTemplateResolvers,
});

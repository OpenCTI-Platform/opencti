/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import type { Resolvers } from '../../generated/graphql';
import {
  addDisseminationList,
  deleteDisseminationList,
  fieldPatchDisseminationList,
  findDisseminationListPaginated,
  findById,
  sendToDisseminationList,
} from './disseminationList-domain';

const disseminationListResolvers: Resolvers = {
  Query: {
    disseminationList: (_, { id }, context) => findById(context, context.user, id),
    disseminationLists: (_, args, context) => findDisseminationListPaginated(context, context.user, args),
  },
  DisseminationList: {},
  Mutation: {
    disseminationListAdd: (_, { input }, context) => {
      return addDisseminationList(context, context.user, input);
    },
    disseminationListDelete: (_, { id }, context) => {
      return deleteDisseminationList(context, context.user, id);
    },
    disseminationListFieldPatch: (_, { id, input }, context) => {
      return fieldPatchDisseminationList(context, context.user, id, input);
    },
    disseminationListSend: (_, { id, input }, context) => {
      return sendToDisseminationList(context, context.user, id, input);
    },
  },
};

export default disseminationListResolvers;

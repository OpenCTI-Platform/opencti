/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { countIndexedFiles, indexedFilesMetrics, resetFileIndexing, searchIndexedFiles } from '../domain/indexedFile';

const indexedFileResolvers = {
  Query: {
    indexedFilesMetrics: () => indexedFilesMetrics(),
    indexedFiles: (_, args, context) => searchIndexedFiles(context, context.user, args),
    indexedFilesCount: (_, args, context) => countIndexedFiles(context, context.user, args),
  },
  IndexedFile: {
    entity: (file, _, context) => context.batch.domainsBatchLoader.load(file.entity_id),
  },
  Mutation: {
    resetFileIndexing: (_, __, context) => resetFileIndexing(context, context.user),
  },
};

export default indexedFileResolvers;

/*
Copyright (c) 2021-2025 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is
licensed under the OpenCTI Enterprise Edition License (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*/

import type { PirDecisionInput, PirExplanationInput } from '../../generated/graphql';
import type { PirDecision } from './engine/pir-engine';
import { arePirExplanationsUnchanged, computePirScore, replacePirExplanations } from './pir-utils';
import type { BasicStoreEntityPir, BasicStoreRelationPir, PirExplanation, PirInformation } from './pir-types';
import type { BasicStoreObject } from '../../types/store';
import { RELATION_IN_PIR } from '../../schema/internalRelationship';

export interface PirDecisionWritePlan {
  // Entities with no in-pir relationship yet and something to flag.
  creates: Array<{ sourceId: string; explanations: PirExplanation[]; score: number }>;
  // In-pir relationships to rewrite, with what to do with the in-pir ref of their source.
  updates: Array<{
    relation: BasicStoreRelationPir;
    explanations: PirExplanation[];
    score: number;
    refAction: 'set' | 'none';
  }>;
  // In-pir relationships left with no explanation.
  deletes: Array<{ relation: BasicStoreRelationPir }>;
  // Entities with no relationship but a leftover ref or pir_information to clean.
  cleanups: string[];
  // Entities whose whole stored state already matches the target.
  unchanged: string[];
  // Entities with no relationship and nothing stored: nothing to do.
  noops: string[];
  // In-pir relationships of an entity beyond its first one (two flagged entities merged, for instance), deleted:
  // an entity keeps one relationship at most.
  duplicates: BasicStoreRelationPir[];
}

/**
 * Read the ids of the in-pir relationships held by a source, as exposed by the loader
 * (denormalized from rel_in-pir.internal_id). The same PIR id may appear more than once.
 *
 * @param source The loaded source.
 * @returns The ids of the PIRs the source is in, duplicates included.
 */
const getInPirRefs = (source: BasicStoreObject | undefined): string[] => {
  return (source?.[RELATION_IN_PIR] as string[] | undefined) ?? [];
};

/**
 * Turn decisions into the entries of the batch mutation.
 *
 * @param decisions The decisions.
 * @returns One entry per decision: the flag explanations become inputs, the unflags are kept.
 */
export const toPirDecisionInputs = (decisions: PirDecision[]): PirDecisionInput[] => {
  return decisions.map((decision) => ({
    sourceId: decision.sourceId,
    explanations: decision.flag.map((explanation) => ({
      criterion_id: explanation.criterion.id,
      dependencies: explanation.dependencies,
    })),
    unflagCriterionIds: decision.unflagCriterionIds,
  }));
};

/**
 * Merge the entries of the same entity into one, the later decision winning per criterion.
 * Inside an entry the explanations win over the unflags, as in replacePirExplanations.
 *
 * @param inputs The entries, in the order they were decided.
 * @returns One entry per source, standing at the position of the first entry of that source.
 */
export const mergePirDecisionInputs = (inputs: PirDecisionInput[]): PirDecisionInput[] => {
  const bySource = new Map<string, { flags: Map<string, PirExplanationInput>; unflags: Set<string> }>();

  inputs.forEach((input) => {
    const merged = bySource.get(input.sourceId) ?? {
      flags: new Map<string, PirExplanationInput>(),
      unflags: new Set<string>(),
    };

    input.unflagCriterionIds.forEach((criterionId) => {
      merged.flags.delete(criterionId);
      merged.unflags.add(criterionId);
    });
    input.explanations.forEach((explanation) => {
      merged.unflags.delete(explanation.criterion_id);
      merged.flags.set(explanation.criterion_id, explanation);
    });

    bySource.set(input.sourceId, merged);
  });

  // Maps keep the insertion order, which is the one of the first entry of each source.
  return [...bySource.entries()].map(([sourceId, {
    flags,
    unflags,
  }]) => ({
    sourceId,
    explanations: [...flags.values()],
    unflagCriterionIds: [...unflags],
  }));
};

/**
 * Cut entries into consecutive chunks, each holding at most a number of entries and a size in bytes.
 * An entry larger than the size alone makes a chunk of its own.
 *
 * @param inputs The entries.
 * @param maxEntries The most entries of a chunk.
 * @param maxBytes The most bytes of a chunk, measured on its JSON.
 * @returns The chunks, the order of the entries is kept.
 */
export const chunkPirDecisionInputs = (
  inputs: PirDecisionInput[],
  maxEntries: number,
  maxBytes: number,
): PirDecisionInput[][] => {
  const chunks: PirDecisionInput[][] = [];
  let chunk: PirDecisionInput[] = [];
  // The JSON of a chunk is "[" + entries joined by "," + "]".
  let chunkBytes = 2;

  inputs.forEach((input) => {
    const entryBytes = Buffer.byteLength(JSON.stringify(input));
    const addedBytes = chunk.length === 0 ? entryBytes : entryBytes + 1;

    if (chunk.length > 0 && (chunk.length >= maxEntries || chunkBytes + addedBytes > maxBytes)) {
      chunks.push(chunk);
      chunk = [];
      chunkBytes = 2;
    }

    chunkBytes += chunk.length === 0 ? entryBytes : entryBytes + 1;
    chunk.push(input);
  });

  if (chunk.length > 0) {
    chunks.push(chunk);
  }

  return chunks;
};

/**
 * Decide the writes a batch of entries needs against the stored state: the in-pir relationships,
 * the in-pir refs and the pir_information of the sources. An entry is unchanged only when the whole
 * state matches its target, so that a retry repairs a partial write.
 *
 * @param pir The PIR the entries are for.
 * @param entries The entries, one per entity.
 * @param current The stored in-pir relationships, by id of the entity: the first one is kept, the others are
 * duplicates to delete.
 * @param sources The loaded sources, by id of the entity.
 * @returns The creations, updates, deletions, cleanups, duplicates, and the entities left untouched.
 */
export const planPirDecisionWrites = (
  pir: BasicStoreEntityPir,
  entries: PirDecisionInput[],
  current: Map<string, BasicStoreRelationPir[]>,
  sources: Map<string, BasicStoreObject>,
): PirDecisionWritePlan => {
  const plan: PirDecisionWritePlan = {
    creates: [],
    updates: [],
    deletes: [],
    cleanups: [],
    unchanged: [],
    noops: [],
    duplicates: [],
  };

  entries.forEach((entry) => {
    const [relation, ...duplicates] = current.get(entry.sourceId) ?? [];
    // Deleted whatever the entry: the relationship kept is enough to apply it.
    plan.duplicates.push(...duplicates);

    const source = sources.get(entry.sourceId);
    const replacing: PirExplanation[] = entry.explanations.map((explanation) => ({
      criterion: { id: explanation.criterion_id },
      dependencies: explanation.dependencies,
    }));
    const explanations = replacePirExplanations(
      relation?.pir_explanation ?? [],
      replacing,
      entry.unflagCriterionIds,
    );
    const refCount = getInPirRefs(source).filter((id) => id === pir.id).length;
    const info = (source?.pir_information as PirInformation[] | undefined)?.find((item) => item.pir_id === pir.id);

    if (explanations.length === 0) {
      if (relation) {
        plan.deletes.push({ relation });
      } else if (refCount > 0 || info) {
        plan.cleanups.push(entry.sourceId);
      } else {
        plan.noops.push(entry.sourceId);
      }
      return;
    }

    const score = computePirScore(pir, explanations);

    if (!relation) {
      plan.creates.push({ sourceId: entry.sourceId, explanations, score });
      return;
    }

    const refAction = refCount === 1 ? 'none' : 'set';
    // A score of 0 is stored as no pir_information for the PIR, as updatePirInformationOnEntity does.
    const sameInformation = score > 0
      ? info?.pir_score === score
      : !info;
    const sameState = arePirExplanationsUnchanged(relation.pir_explanation, explanations)
      && relation.pir_score === score
      && duplicates.length === 0
      && refCount === 1
      && sameInformation;

    if (sameState) {
      plan.unchanged.push(entry.sourceId);
    } else {
      plan.updates.push({ relation, explanations, score, refAction });
    }
  });

  return plan;
};

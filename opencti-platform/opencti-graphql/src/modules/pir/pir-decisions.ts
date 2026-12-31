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
import { arePirExplanationsUnchanged, computePirScore, isSameExplanation, replacePirExplanations } from './pir-utils';
import type { BasicStoreEntityPir, BasicStoreRelationPir, PirExplanation, PirInformation } from './pir-types';
import type { BasicStoreObject } from '../../types/store';
import { FunctionalError } from '../../config/errors';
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
 * Refuse entries mixing the decisions of a rescan and live ones: a call carries one kind only, as the rescan
 * ones are guarded and the live ones are not.
 *
 * @param inputs The entries.
 */
export const assertPirDecisionInputsKind = (inputs: PirDecisionInput[]) => {
  const rescanCount = inputs.filter((input) => input.fromRescan === true).length;
  if (rescanCount > 0 && rescanCount < inputs.length) {
    throw FunctionalError('PIR decisions of a rescan and live decisions cannot be applied together');
  }
};

/**
 * Merge the entries of the same entity into one, the later decision winning per criterion.
 * Inside an entry the explanations win over the unflags, as in replacePirExplanations.
 *
 * @param inputs The entries, in the order they were decided, all from a rescan or all live.
 * @returns One entry per source, standing at the position of the first entry of that source.
 */
export const mergePirDecisionInputs = (inputs: PirDecisionInput[]): PirDecisionInput[] => {
  assertPirDecisionInputsKind(inputs);
  const fromRescan = inputs.some((input) => input.fromRescan === true);
  const bySource = new Map<string, {
    flags: Map<string, PirExplanationInput>;
    unflags: Set<string>;
    seen: Map<string, PirExplanationInput>;
    seenUnexplained: Set<string>;
  }>();

  inputs.forEach((input) => {
    const merged = bySource.get(input.sourceId) ?? {
      flags: new Map<string, PirExplanationInput>(),
      unflags: new Set<string>(),
      seen: new Map<string, PirExplanationInput>(),
      seenUnexplained: new Set<string>(),
    };

    input.unflagCriterionIds.forEach((criterionId) => {
      merged.flags.delete(criterionId);
      merged.unflags.add(criterionId);
    });
    // What the later entry read of a criterion replaces what the earlier one read.
    (input.seenExplanations ?? []).forEach((explanation) => {
      merged.seenUnexplained.delete(explanation.criterion_id);
      merged.seen.set(explanation.criterion_id, explanation);
    });
    (input.seenUnexplainedCriterionIds ?? []).forEach((criterionId) => {
      merged.seen.delete(criterionId);
      merged.seenUnexplained.add(criterionId);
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
    seen,
    seenUnexplained,
  }]) => ({
    sourceId,
    explanations: [...flags.values()],
    unflagCriterionIds: [...unflags],
    ...(fromRescan ? {
      fromRescan,
      seenExplanations: [...seen.values()],
      seenUnexplainedCriterionIds: [...seenUnexplained],
    } : {}),
  }));
};

/**
 * Guard the entries of a rescan against the live writes done since the scan read the data. A flag, a refresh or an
 * unflag of a criterion is kept only when the stored explanation of the criterion is still what the scan read: none for
 * a flag, the explanation seen for a refresh or an unflag. Without what the scan read, nothing proves the write is
 * still the one to do: it is skipped. An unflag of a criterion not stored writes nothing, it is kept. Then the
 * dependencies whose element no longer exists are dropped, and an explanation left empty is dropped. Live entries are
 * returned as they are.
 * Known limit, accepted: a live decision equal to what is stored writes nothing, so the guard cannot see it. When the
 * data stops matching then matches again between the evaluation of a chunk and its publish, and the live manager
 * publishes its re-confirmation within that window, the unflag of the scan is applied after it: the source stays
 * unflagged until a later event or rescan. Outside that window, the queue being first in first out, a later live flag
 * is applied after the unflag and restores it.
 *
 * @param entries The entries.
 * @param existingElementIds The internal ids of the dependency elements that still exist.
 * @param current The in-pir relationships stored, by source.
 * @returns The guarded entries to apply, in the same order, and the number of entries the guard left with nothing
 * to apply, which are not returned.
 */
export const guardPirRescanInputs = (
  entries: PirDecisionInput[],
  existingElementIds: Set<string>,
  current: Map<string, BasicStoreRelationPir[]>,
): { entries: PirDecisionInput[]; emptied: number } => {
  let emptied = 0;
  const guarded = entries.flatMap((entry) => {
    if (!entry.fromRescan) {
      return [entry];
    }

    const stored = (current.get(entry.sourceId) ?? []).flatMap((relation) => relation.pir_explanation);
    const storedOf = (criterionId: string) => stored.find((explanation) => explanation.criterion.id === criterionId);

    /**
     * Tell whether the stored explanation of a criterion is still the one the scan read.
     *
     * @param criterionId The criterion.
     * @returns True when the scan read it explained and it is stored the same, or read it not explained and it is not
     * stored.
     */
    const isStoredAsSeen = (criterionId: string): boolean => {
      const storedExplanation = storedOf(criterionId);
      const seen = (entry.seenExplanations ?? []).find((explanation) => explanation.criterion_id === criterionId);
      if (seen) {
        return !!storedExplanation && isSameExplanation(
          {
            criterion: { id: criterionId },
            dependencies: seen.dependencies,
          },
          storedExplanation,
        );
      }

      return !storedExplanation && (entry.seenUnexplainedCriterionIds ?? []).includes(criterionId);
    };

    const explanations = entry.explanations
      .filter((explanation) => isStoredAsSeen(explanation.criterion_id))
      .map((explanation) => ({
        ...explanation,
        dependencies: explanation.dependencies.filter((dependency) => existingElementIds.has(dependency.element_id)),
      }))
      .filter((explanation) => explanation.dependencies.length > 0);
    const unflagCriterionIds = entry.unflagCriterionIds
      .filter((criterionId) => !storedOf(criterionId) || isStoredAsSeen(criterionId));

    // An entry the guard emptied writes nothing, not even a repair.
    if (
      explanations.length + unflagCriterionIds.length === 0
      && entry.explanations.length + entry.unflagCriterionIds.length > 0
    ) {
      emptied += 1;

      return [];
    }

    return [{
      ...entry,
      explanations,
      unflagCriterionIds,
    }];
  });

  return {
    entries: guarded,
    emptied,
  };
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

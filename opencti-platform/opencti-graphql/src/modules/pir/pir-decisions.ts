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
import { computePirScore, keepCurrentPirExplanations, replacePirExplanations } from './pir-utils';
import type { BasicStoreEntityPir, BasicStoreRelationPir, PirExplanation } from './pir-types';

// The decision of one entity for a PIR: the explanations to set and the criteria to drop.
export type { PirDecisionInput };

export interface PirDecisionWritePlan {
  // Entities with no in-pir relationship yet and something to flag.
  creates: Array<{ sourceId: string; explanations: PirExplanation[]; score: number }>;
  // In-pir relationships to rewrite with their new explanations.
  updates: Array<{ relation: BasicStoreRelationPir; explanations: PirExplanation[]; score: number }>;
  // In-pir relationships left with no explanation.
  deletes: Array<{ relation: BasicStoreRelationPir }>;
  // Entities with no relationship and nothing left to flag.
  noops: string[];
}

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
      scoring_rule_ids: explanation.scoring_rule_ids,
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
  const flagsBySource = new Map<string, Map<string, PirExplanationInput>>();
  const unflagsBySource = new Map<string, Set<string>>();

  inputs.forEach((input) => {
    const flags = flagsBySource.get(input.sourceId) ?? new Map<string, PirExplanationInput>();
    const unflags = unflagsBySource.get(input.sourceId) ?? new Set<string>();

    input.unflagCriterionIds.forEach((criterionId) => {
      flags.delete(criterionId);
      unflags.add(criterionId);
    });
    input.explanations.forEach((explanation) => {
      unflags.delete(explanation.criterion_id);
      flags.set(explanation.criterion_id, explanation);
    });

    flagsBySource.set(input.sourceId, flags);
    unflagsBySource.set(input.sourceId, unflags);
  });

  // Maps keep the insertion order, which is the one of the first entry of each source.
  return [...flagsBySource.entries()].map(([sourceId, flags]) => ({
    sourceId,
    explanations: [...flags.values()],
    unflagCriterionIds: [...(unflagsBySource.get(sourceId) ?? [])],
  }));
};

/**
 * Decide the writes a batch of entries needs against the in-pir relationships currently stored.
 * The new explanations of an entity are its current ones with the entry applied.
 *
 * @param pir The PIR the entries are for.
 * @param entries The entries, one per entity.
 * @param current The stored in-pir relationships, by id of the entity.
 * @param entityTypes The type of each entity, by id: the score is out of the maximum of the type.
 * @returns The creations, updates, deletions and the entities left untouched.
 */
export const planPirDecisionWrites = (
  pir: BasicStoreEntityPir,
  entries: PirDecisionInput[],
  current: Map<string, BasicStoreRelationPir>,
  entityTypes: Map<string, string>,
): PirDecisionWritePlan => {
  const plan: PirDecisionWritePlan = { creates: [], updates: [], deletes: [], noops: [] };

  entries.forEach((entry) => {
    const relation = current.get(entry.sourceId);
    const replacing: PirExplanation[] = entry.explanations.map((explanation) => ({
      criterion: { id: explanation.criterion_id },
      dependencies: explanation.dependencies,
      scoring_rule_ids: explanation.scoring_rule_ids ?? [],
    }));
    // The criteria and scoring rules removed by an edit since the decision was taken are dropped.
    const explanations = keepCurrentPirExplanations(pir, replacePirExplanations(
      relation?.pir_explanation ?? [],
      replacing,
      entry.unflagCriterionIds,
    ));

    if (explanations.length === 0) {
      if (relation) {
        plan.deletes.push({ relation });
      } else {
        plan.noops.push(entry.sourceId);
      }
      return;
    }

    const score = computePirScore(pir, entityTypes.get(entry.sourceId) ?? '', explanations);
    if (relation) {
      plan.updates.push({ relation, explanations, score });
    } else {
      plan.creates.push({ sourceId: entry.sourceId, explanations, score });
    }
  });

  return plan;
};

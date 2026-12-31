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

import React from 'react';
import { Text, Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import { useFormatter } from '../../../../components/i18n';
import PirRadialScore from './PirRadialScore';

interface PirScoreProps {
  score: number;
  explanations: ReadonlyArray<{ readonly criterion: { readonly id: string } }>;
  criteria: ReadonlyArray<{ readonly id: string; readonly name: string }>;
}

/**
 * The score of a flagged element, explained on hover by the criteria of the PIR it matches.
 */
const PirScore = ({
  score,
  explanations,
  criteria,
}: PirScoreProps) => {
  const { t_i18n } = useFormatter();
  const matchedIds = new Set(explanations.map(({ criterion }) => criterion.id));
  const matched = criteria.filter(({ id }) => matchedIds.has(id));

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <div>
          <PirRadialScore value={score} />
        </div>
      </TooltipTrigger>
      <TooltipContent>
        <Text variant="content-compact" className="block font-semibold">
          {t_i18n('Score {score}: matched {matched} of {total} criteria', {
            values: {
              score,
              matched: matched.length,
              total: criteria.length,
            },
          })}
        </Text>
        {matched.map((criterion) => (
          <Text
            key={criterion.id}
            variant="content-compact"
            className="block"
          >
            {criterion.name}
          </Text>
        ))}
      </TooltipContent>
    </Tooltip>
  );
};

export default PirScore;

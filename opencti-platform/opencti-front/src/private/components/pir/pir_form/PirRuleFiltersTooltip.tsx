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

import React, { ReactNode } from 'react';
import { Text, Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import { Box } from '@mui/material';
import TasksFilterValueContainer from '../../../../components/TasksFilterValueContainer';
import { isFilterGroupNotEmpty } from '../../../../utils/filters/filtersUtils';
import type { PirRuleFormData } from './pir-form-utils';
import { ruleFilterEntityTypes } from './PirRuleField';

interface PirRuleFiltersTooltipProps {
  rules: ReadonlyArray<PirRuleFormData>;
  subjectTypes: string[];
  children: ReactNode;
}

/**
 * Shows, on hover of a rule or group name, the filters each of its rules matches, as the background tasks show theirs.
 * Without any filter, the name is shown alone.
 *
 * @param props.rules The rules of the rule or group.
 * @param props.subjectTypes The flagged entity types, to read the filters of an entity rule.
 * @param props.children The name.
 */
const PirRuleFiltersTooltip = ({ rules, subjectTypes, children }: PirRuleFiltersTooltipProps) => {
  const withFilters = rules.filter((rule) => isFilterGroupNotEmpty(rule.filters));
  if (withFilters.length === 0) return <>{children}</>;

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span style={{ cursor: 'help', textDecoration: 'underline dotted', textUnderlineOffset: 3 }}>{children}</span>
      </TooltipTrigger>
      <TooltipContent>
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1, maxWidth: 520 }}>
          {withFilters.map((rule, index) => (
            <div key={index}>
              {rules.length > 1 && rule.name && <Text as="div" variant="content-compact-bold">{rule.name}</Text>}
              <TasksFilterValueContainer filters={rule.filters} entityTypes={ruleFilterEntityTypes(rule.kind, subjectTypes)} />
            </div>
          ))}
        </Box>
      </TooltipContent>
    </Tooltip>
  );
};

export default PirRuleFiltersTooltip;

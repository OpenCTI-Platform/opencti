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
import Tag from '@common/tag/Tag';

interface PirCriteriaNamesProps {
  names: string[];
}

/**
 * The criteria of a custom PIR in a list row, where their rules do not fit: the first two names, all of them on hover.
 */
const PirCriteriaNames = ({ names }: PirCriteriaNamesProps) => {
  const hidden = names.length - 2;

  return (
    <div
      className="flex items-center gap-2 min-w-0"
      title={names.join(', ')}
    >
      {names.slice(0, 2).map((name, index) => (
        <Tag
          key={index}
          label={name}
          labelTextTransform="none"
          disableTooltip
        />
      ))}
      {hidden > 0 && <span>{`+${hidden}`}</span>}
    </div>
  );
};

export default PirCriteriaNames;

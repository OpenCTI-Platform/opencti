/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { useMemo } from 'react';
import { PirThreatMapFragment$data } from './__generated__/PirThreatMapFragment.graphql';
import { getNodes } from '../../../../../utils/connection';
import { minutesBetweenDates } from '../../../../../utils/Time';
import { itemColor } from '../../../../../utils/Colors';
import { ApexPirThreatMapSeries, PirThreatMapMarker } from './pirThreatMapUtils';

interface UseBuildScatterDataArgs {
  stixDomainObjects: PirThreatMapFragment$data['stixDomainObjects'];
  entityTypes: string[];
}

const useBuildScatterData = ({
  stixDomainObjects,
  entityTypes,
}: UseBuildScatterDataArgs) => {
  const MIN_DIFF_DATE = 1080; // 1080min = 18h.
  const MIN_DIFF_SCORE = 5;

  const series: ApexPirThreatMapSeries = useMemo(() => {
    const groupedData: PirThreatMapMarker[][] = [];
    getNodes(stixDomainObjects).forEach((d) => {
      const item = {
        id: d.id,
        date: d.refreshed_at,
        score: d.pirInformation?.pir_score ?? 0,
        name: d?.representative?.main ?? '',
        type: d?.entity_type ?? '',
      };
      if (entityTypes.includes(item.type)) {
        if (Object.keys(groupedData).length === 0) {
          groupedData.push([item]);
        } else {
          let filled = false;
          for (const group of groupedData) {
            const diffDate = Math.abs(minutesBetweenDates(group[0].date, item.date));
            const diffScore = Math.abs(group[0].score - item.score);
            if (diffDate < MIN_DIFF_DATE && diffScore < MIN_DIFF_SCORE) {
              group.push(item);
              filled = true;
              break;
            }
          }
          if (!filled) groupedData.push([item]);
        }
      }
    });

    return groupedData.map((group) => {
      const item = group[0];
      const color = group.length > 1 ? '#ffffff' : itemColor(item.type);
      return {
        data: [{
          x: new Date(item.date),
          y: item.score,
          fillColor: color,
          meta: {
            group,
            size: group.length,
          },
        }],
      };
    });
  }, [stixDomainObjects, entityTypes]);

  return series;
};

export default useBuildScatterData;

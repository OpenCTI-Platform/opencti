/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

export interface PirThreatMapMarker {
  id: string;
  date: string;
  score: number;
  name: string;
  type: string;
}

export type ApexPirThreatMapSeries = {
  data: [{
    x: Date;
    y: number;
    fillColor: string;
    meta: {
      size: number;
      group: PirThreatMapMarker[];
    };
  }];
}[];

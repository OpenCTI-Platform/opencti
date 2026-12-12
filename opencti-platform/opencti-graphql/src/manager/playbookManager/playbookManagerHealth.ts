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

import conf from '../../config/conf';

const DEFAULT_MAX_LAG_SECONDS = 600; // 10 minutes

const readMaxLagSeconds = () => {
  const value = Number(conf.get('playbook_manager:max_lag_seconds'));
  return Number.isFinite(value) && value > 0 ? value : DEFAULT_MAX_LAG_SECONDS;
};

export const PLAYBOOK_MANAGER_MAX_LAG_MS = readMaxLagSeconds() * 1000;

/** The time part (ms) of a stream event id `<ms>-<seq>`, 0 when absent. */
export const streamEventIdTime = (eventId: string | null | undefined) => {
  if (!eventId) {
    return 0;
  }
  const time = Number(eventId.split('-')[0]);
  return Number.isFinite(time) ? time : 0;
};

export interface PlaybookManagerLagInput {
  lastProcessedEventId: string | null | undefined;
  firstStreamEventId: string | null | undefined;
  lastStreamEventId: string | null | undefined;
  maxLagMs?: number;
}

export interface PlaybookManagerLag {
  lagMs: number;
  isBehindRetention: boolean;
  isLagging: boolean;
  inGoodHealth: boolean;
}

/**
 * Health of the playbook manager stream consumer.
 * The manager is unhealthy when it is behind the middle of the stream retention
 * (events about to be lost) OR when it lags the newest stream event by more than
 * maxLagMs (playbooks run late), whichever comes first.
 */
export const computePlaybookManagerLag = ({
  lastProcessedEventId,
  firstStreamEventId,
  lastStreamEventId,
  maxLagMs = PLAYBOOK_MANAGER_MAX_LAG_MS,
}: PlaybookManagerLagInput): PlaybookManagerLag => {
  const processedTime = streamEventIdTime(lastProcessedEventId);
  const lastStreamTime = streamEventIdTime(lastStreamEventId);
  const firstStreamTime = streamEventIdTime(firstStreamEventId);
  const middleStreamTime = (lastStreamTime + firstStreamTime) / 2;
  const isBehindRetention = processedTime < middleStreamTime;
  const lagMs = Math.max(0, lastStreamTime - processedTime);
  const isLagging = lagMs > maxLagMs;
  return { lagMs, isBehindRetention, isLagging, inGoodHealth: !isBehindRetention && !isLagging };
};

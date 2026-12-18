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

import type { JSONSchemaType } from 'ajv';
import type { StixObject, StixOpenctiExtensionSDO, StixBundle } from '../../types/stix-2-1-common';
import { STIX_EXT_OCTI } from '../../types/stix-2-1-extensions';
import type { BasicStoreEntity, StoreEntity } from '../../types/store';
import type { StreamDataEvent } from '../../types/event';

export const ENTITY_TYPE_PLAYBOOK = 'Playbook';

export interface BasicStoreEntityPlaybook extends BasicStoreEntity {
  internal_id: string;
  name: string;
  description: string;
  playbook_start: string;
  playbook_mode: null | 'stream' | 'cron';
  playbook_running: boolean;
  playbook_debug?: boolean;
  playbook_definition: string;
}

export interface StoreEntityPlaybook extends StoreEntity {
  name: string;
  description: string;
}

export interface StixPlaybook extends StixObject {
  name: string;
  description: string;
  extensions: {
    [STIX_EXT_OCTI]: StixOpenctiExtensionSDO;
  };
}

export interface NodeInstance<T extends object> {
  id: string;
  name: string;
  component_id: string;
  configuration: T;
}

export interface PlaybookExecution {
  output_port: string | undefined;
  forceBundleTracking?: boolean;
  bundle: StixBundle;
  // The step failed, and the execution still goes on through `output_port`:
  // the trace shows the step as failed, with this error.
  error?: string;
}

// What an asynchronous step started: the trace shows the step as waiting
// with this message until the outside party resumes the execution.
export interface PlaybookNotification { message: string }

export interface PlaybookExecutionStep<T extends object> {
  component: PlaybookComponent<T>;
  instance: NodeDefinition;
}

export interface ExecutorParameters<T extends object> {
  eventId: string;
  executionId: string;
  playbookId: string;
  dataInstanceId: string;
  previousPlaybookNodeId: string | undefined;
  playbookNode: NodeInstance<T>;
  previousStepBundle: StixBundle | null;
  bundle: StixBundle;
  event?: StreamDataEvent;
}

export type PlaybookCategory =
  | 'start_playbook'
  | 'transform_and_enrich'
  | 'share_and_access'
  | 'end_playbook';

export interface PlaybookComponent<T extends object> {
  id: string;
  name: string;
  description: string;
  icon: string;
  category: PlaybookCategory;
  is_entry_point: boolean;
  is_internal: boolean;
  ports: PortDefinition[];
  configuration_schema: JSONSchemaType<T> | undefined;
  schema: () => Promise<JSONSchemaType<T>> | Promise<undefined>;
  executor: (parameters: ExecutorParameters<T>) => Promise<PlaybookExecution>;
  notify?: (parameters: ExecutorParameters<T>) => Promise<void | PlaybookNotification>;
}

export interface PortDefinition {
  id: string;
  type: 'in' | 'out';
}

export interface NodeDefinition {
  id: string;
  name: string;
  position: { x: number; y: number };
  component_id: string;
  configuration: string; // json
  description?: string;
}

export interface LinkDefinition {
  id: string;
  from: {
    port: string;
    id: string;
  };
  to: {
    id: string;
  };
}

export interface ComponentDefinition {
  nodes: NodeDefinition[];
  links: LinkDefinition[];
}

export const playbookComponentDefinition: JSONSchemaType<ComponentDefinition> = {
  type: 'object',
  properties: {
    nodes: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          id: { type: 'string' },
          name: { type: 'string' },
          position: {
            type: 'object',
            properties: {
              x: { type: 'number' },
              y: { type: 'number' },
            },
            required: ['x', 'y'],
          },
          component_id: { type: 'string' },
          configuration: { type: 'string' },
          description: { type: 'string', nullable: true },
        },
        required: ['id', 'name', 'position', 'component_id', 'configuration'],
      },
    },
    links: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          id: { type: 'string' },
          from: {
            type: 'object',
            properties: {
              id: { type: 'string' },
              port: { type: 'string' },
            },
            required: ['id', 'port'],
          },
          to: {
            type: 'object',
            properties: {
              id: { type: 'string' },
            },
            required: ['id'],
          },
        },
        required: ['id', 'from', 'to'],
      },
    },
  },
  required: ['nodes', 'links'],
};

export const playbookBundleElementsToApply = {
  allElements: {
    value: 'all-elements',
    title: 'All elements in the bundle',
  },
  onlyMain: {
    value: 'only-main',
    title: 'Only main element in the bundle',
  },
  allExceptMain: {
    value: 'all-except-main',
    title: 'All except main element in the bundle',
  },
} as const;

type PlaybookElementsToApplyKey = keyof typeof playbookBundleElementsToApply;
export type PlaybookBundleElementsToApply = (typeof playbookBundleElementsToApply)[PlaybookElementsToApplyKey]['value'];

/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { v4 as uuidv4 } from 'uuid';
import { ABSTRACT_INTERNAL_OBJECT } from '../../schema/general';
import { type ModuleDefinition, registerDefinition } from '../../schema/module';
import { ENTITY_TYPE_PLAYBOOK, playbookComponentDefinition, type StixPlaybook, type StoreEntityPlaybook } from './playbook-types';
import convertEntityPlaybookToStix from './playbook-converter';
import { draftChange } from '../../schema/attribute-definition';

const ENTITY_PLAYBOOK_DEFINITION: ModuleDefinition<StoreEntityPlaybook, StixPlaybook> = {
  type: {
    id: 'playbook',
    name: ENTITY_TYPE_PLAYBOOK,
    category: ABSTRACT_INTERNAL_OBJECT,
    aliased: false,
  },
  identifier: {
    definition: {
      [ENTITY_TYPE_PLAYBOOK]: () => uuidv4(),
    },
  },
  attributes: [
    { name: 'name', label: 'Name', type: 'string', format: 'short', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: true },
    { name: 'description', label: 'Description', type: 'string', format: 'text', mandatoryType: 'customizable', editDefault: true, multiple: false, upsert: false, isFilterable: true },
    { name: 'playbook_running', label: 'Playbook running', type: 'boolean', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: true },
    { name: 'playbook_start', label: 'Start', type: 'string', format: 'short', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: false },
    { name: 'playbook_definition', label: 'Playbook definition', type: 'string', format: 'json', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, schemaDef: playbookComponentDefinition, isFilterable: false },
    { ...draftChange, isFilterable: false },
  ],
  relations: [],
  representative: (stix: StixPlaybook) => {
    return stix.name;
  },
  converter_2_1: convertEntityPlaybookToStix,
};

registerDefinition(ENTITY_PLAYBOOK_DEFINITION);

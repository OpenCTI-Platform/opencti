/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import type { BasicStoreEntity, StoreEntity } from '../../types/store';
import type { StixObject, StixOpenctiExtensionSDO } from '../../types/stix-2-1-common';
import { STIX_EXT_OCTI } from '../../types/stix-2-1-extensions';

export const ENTITY_TYPE_DISSEMINATION_LIST = 'DisseminationList';

export interface BasicStoreEntityDisseminationList extends BasicStoreEntity {
  name: string;
  emails: string[];
  description: string;
}

export interface StoreEntityDisseminationList extends StoreEntity {
  name: string;
  emails: string[];
  description: string;
}

export interface StixDisseminationList extends StixObject {
  name: string;
  emails: string[];
  description: string;
  extensions: {
    [STIX_EXT_OCTI]: StixOpenctiExtensionSDO;
  };
}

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

import { getParentTypes } from '../../../schema/schemaUtils';

// A leaf module: it imports no engine module, so every engine module can use it without an import cycle.

/**
 * Tell if a type is one of the given types, or a child of one of them.
 * Abstract types (Stix-Domain-Object, Threat-Actor, Container, stix-relationship...) match their concrete children.
 *
 * @param type The concrete type to check.
 * @param types The types to match.
 * @returns True if the type or one of its parents is in the types.
 */
export const isTypeMatching = (type: string, types: string[]): boolean => {
  return types.includes(type)
    || (getParentTypes(type) as string[]).some((parentType) => types.includes(parentType));
};

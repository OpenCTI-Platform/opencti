import { isStixCyberObservable } from './stixCyberObservable';
import { isStixDomainObject } from './stixDomainObject';
import { isStixMetaObject } from './stixMetaObject';
import { isInternalObject } from './internalObject';
import { ABSTRACT_BASIC_OBJECT, ABSTRACT_STIX_CORE_OBJECT, ABSTRACT_STIX_OBJECT } from './general';
import { isStixRelationshipExceptRef } from './stixRelationship';
import { RELATION_PARTICIPATE_TO, RELATION_IN_PIR } from './internalRelationship';
import type { StoreObject } from '../types/store';
import { BadUserInputError } from '../config/errors';

export const INTERNAL_EXPORTABLE_TYPES = [RELATION_PARTICIPATE_TO, RELATION_IN_PIR];

export const isStixCoreObject = (type: string) => isStixDomainObject(type) || isStixCyberObservable(type) || type === ABSTRACT_STIX_CORE_OBJECT;
// Keep only the allowed types of a caller supplied list. The default type applies only when no type is supplied
export const restrictTypes = (types: string[] | null | undefined, isAllowed: (type: string) => boolean, defaultType: string): string[] => {
  if (!types || types.length === 0) {
    return [defaultType];
  }
  const allowed = types.filter((type) => isAllowed(type));
  if (allowed.length === 0) {
    throw BadUserInputError('Incorrect types', { types });
  }
  return allowed;
};
export const isStixObject = (type: string) => isStixCoreObject(type) || isStixMetaObject(type) || type === ABSTRACT_STIX_OBJECT;
export const isBasicObject = (type: string) => isInternalObject(type) || isStixObject(type) || type === ABSTRACT_BASIC_OBJECT;
export const isStixExportableInStreamData = (instance: StoreObject) => isStixObject(instance.entity_type)
  || isStixRelationshipExceptRef(instance.entity_type)
  || INTERNAL_EXPORTABLE_TYPES.includes(instance.entity_type);

export const stixCoreObjectOptions = {
  StixCoreObjectsOrdering: {
    opinions_metrics_mean: 'opinions_metrics.mean',
    opinions_metrics_max: 'opinions_metrics.max',
    opinions_metrics_min: 'opinions_metrics.min',
    opinions_metrics_total: 'opinions_metrics.total',
  },
};

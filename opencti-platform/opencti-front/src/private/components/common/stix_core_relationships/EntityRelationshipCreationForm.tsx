import React, { ComponentProps, FunctionComponent } from 'react';
import useAuth from '../../../../utils/hooks/useAuth';
import { resolveAllowedRelationsTypes } from '../../../../utils/Relation';
import StixCoreRelationshipCreationForm from './StixCoreRelationshipCreationForm';
import type { TargetEntity } from './StixCoreRelationshipCreationFromEntity';

type FormProps = ComponentProps<typeof StixCoreRelationshipCreationForm>;

interface EntityRelationshipCreationFormProps extends Partial<Omit<FormProps, 'fromEntities' | 'toEntities' | 'relationshipTypes'>> {
  fromEntities: TargetEntity[];
  toEntities: TargetEntity[];
  allowedRelationshipTypes?: string[] | null;
}

// Creation form between entities, offering the relationship types allowed between them
const EntityRelationshipCreationForm: FunctionComponent<EntityRelationshipCreationFormProps> = ({
  fromEntities,
  toEntities,
  allowedRelationshipTypes,
  handleReverseRelation,
  ...formProps
}) => {
  const { schema } = useAuth();
  const mapping = schema?.schemaRelationsTypesMapping ?? new Map();
  const fromType = fromEntities[0].entity_type;
  const toType = toEntities[0].entity_type;
  const relationshipTypes = resolveAllowedRelationsTypes(fromType, toType, mapping, allowedRelationshipTypes);
  const canReverse = resolveAllowedRelationsTypes(toType, fromType, mapping, allowedRelationshipTypes).length > 0;
  return (
    <StixCoreRelationshipCreationForm
      {...formProps as FormProps}
      fromEntities={fromEntities}
      toEntities={toEntities}
      relationshipTypes={relationshipTypes}
      handleReverseRelation={canReverse ? handleReverseRelation : undefined}
    />
  );
};

export default EntityRelationshipCreationForm;

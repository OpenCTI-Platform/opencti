import type { Resolvers } from '../../generated/graphql';
import {
  addProcedure,
  findProcedureById,
  findProcedurePaginated,
  procedureCommand,
  procedureComponents,
  procedureObservablesPaginated,
  procedureSources,
  refreshProcedureFingerprint,
  setProcedureComponents,
} from './procedure-domain';
import {
  stixDomainObjectAddRelation,
  stixDomainObjectCleanContext,
  stixDomainObjectDelete,
  stixDomainObjectDeleteRelation,
  stixDomainObjectEditContext,
  stixDomainObjectEditField,
} from '../../domain/stixDomainObject';
import { loadThroughDenormalized } from '../../resolvers/stix';
import { INPUT_KILLCHAIN } from '../../schema/general';
import { ENTITY_TYPE_PROCEDURE } from './procedure-types';
import { RELATION_KILL_CHAIN_PHASE } from '../../schema/stixRefRelationship';

// Fields the fingerprint is computed from: editing one of them recomputes it.
const FINGERPRINT_SOURCE_KEYS = ['x_mitre_platforms', INPUT_KILLCHAIN];

const procedureResolvers: Resolvers = {
  Query: {
    procedure: (_, { id }, context) => findProcedureById(context, context.user, id),
    procedures: (_, args, context) => findProcedurePaginated(context, context.user, args),
  },
  Procedure: {
    killChainPhases: (procedure, _, context) => loadThroughDenormalized(context, context.user, procedure, INPUT_KILLCHAIN, { sortBy: 'phase_name' }),
    procedureObservables: (procedure, args, context) => procedureObservablesPaginated<any>(context, context.user, procedure.id, args),
    procedureCommand: (procedure, _, context) => procedureCommand<any>(context, context.user, procedure.id),
    procedureSources: (procedure, _, context) => procedureSources<any>(context, context.user, procedure.id),
    procedureComponents: (procedure, _, context) => procedureComponents(context, context.user, procedure.id) as any,
  },
  Mutation: {
    procedureAdd: (_, { input }, context) => {
      return addProcedure(context, context.user, input);
    },
    procedureDelete: (_, { id }, context) => {
      return stixDomainObjectDelete(context, context.user, id, ENTITY_TYPE_PROCEDURE);
    },
    procedureComponentsSet: (_, { id, components }, context) => {
      return setProcedureComponents(context, context.user, id, components);
    },
    procedureFieldPatch: async (_, { id, input, commitMessage, references }, context) => {
      const edited = await stixDomainObjectEditField(context, context.user, id, input, { commitMessage, references });
      if (!input.some((i) => FINGERPRINT_SOURCE_KEYS.includes(i.key))) {
        return edited;
      }
      return refreshProcedureFingerprint(context, context.user, id);
    },
    procedureContextPatch: (_, { id, input }, context) => {
      return stixDomainObjectEditContext(context, context.user, id, input);
    },
    procedureContextClean: (_, { id }, context) => {
      return stixDomainObjectCleanContext(context, context.user, id);
    },
    procedureRelationAdd: async (_, { id, input }, context) => {
      const relation = await stixDomainObjectAddRelation(context, context.user, id, input);
      if (input.relationship_type === RELATION_KILL_CHAIN_PHASE) {
        await refreshProcedureFingerprint(context, context.user, id);
      }
      return relation;
    },
    procedureRelationDelete: async (_, { id, toId, relationship_type: relationshipType }, context) => {
      const procedure = await stixDomainObjectDeleteRelation(context, context.user, id, toId, relationshipType);
      if (relationshipType !== RELATION_KILL_CHAIN_PHASE) {
        return procedure;
      }
      return refreshProcedureFingerprint(context, context.user, id);
    },
  },
};

export default procedureResolvers;

import { formatDate } from '../../../../utils/Time';
import type { StixCoreRelationshipCreationFromEntityForm } from './StixCoreRelationshipCreationFromEntity';

// Input of the mutation creating one relationship, from the values of the creation form
const buildRelationshipAddInput = (
  values: StixCoreRelationshipCreationFromEntityForm,
  fromId: string,
  toId: string,
) => ({
  ...values,
  fromId,
  toId,
  confidence: parseInt(values.confidence, 10),
  start_time: formatDate(values.start_time),
  stop_time: formatDate(values.stop_time),
  createdBy: values.createdBy?.value,
  killChainPhases: values.killChainPhases.map((n) => n.value),
  objectMarking: values.objectMarking.map((n) => n.value),
  externalReferences: values.externalReferences.map((n) => n.value),
  ...(values.coverage_information && {
    coverage_information: values.coverage_information.map(({ coverage_name, coverage_score }) => ({
      coverage_name,
      coverage_score: typeof coverage_score === 'string' ? parseInt(coverage_score, 10) : coverage_score,
    })),
  }),
});

export default buildRelationshipAddInput;

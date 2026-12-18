import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
// import modules to be able to test correctly types
import '../../../src/modules/index';

// basic set
// import stixBundle from '../../data/DATA-TEST-STIX2_v2.json';

// specific data object that are not covered by the basic set, all recorded from real stream events
import stixReports from '../../data/stream-events/stream-event-stix2-reports.json';
import stixIndicators from '../../data/stream-events/stream-event-stix2-indicators.json';
import stixMalwares from '../../data/stream-events/stream-event-stix2-malwares.json';
import stixIncidents from '../../data/stream-events/stream-event-stix2-incidents.json';
import stixRfis from '../../data/stream-events/stream-event-stix2-rfis.json';
import stixSightings from '../../data/stream-events/stream-event-stix2-sightings.json';
import stixRelationships from '../../data/stream-events/stream-event-stix2-relationships.json';
import stixObservables from '../../data/stream-events/stream-event-stix2-observables.json';

import * as testers from '../../../src/utils/filtering/filtering-stix/stix-testers';
import type { Filter } from '../../../src/generated/graphql';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';

describe('Stix filter testers', () => {
  describe('by Markings (key=objectMarking)', () => {
    const stixWithMarkings = stixIndicators[0];
    const stixWithoutMarkings = stixReports[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['objectMarking'],
        mode: 'or',
        operator: 'eq',
        values: ['<some-id>', 'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9'],
      } as Filter;
      expect(testers.testMarkingFilter(stixWithMarkings, filter)).toEqual(true);
      expect(testers.testMarkingFilter(stixWithoutMarkings, filter)).toEqual(false);

      filter = {
        key: ['objectMarking'],
        mode: 'and',
        operator: 'eq',
        values: ['<some-id>'],
      } as Filter;
      expect(testers.testMarkingFilter(stixWithMarkings, filter)).toEqual(false);
      expect(testers.testMarkingFilter(stixWithoutMarkings, filter)).toEqual(false);
    });
  });

  describe('by Entity Type (key=entity_type)', () => {
    const report = stixReports[0];
    const stixWithExtType = stixIndicators[0];

    it('should test positive for a stix object with matching filter, using generated internal type', () => {
      let filter: Filter = {
        key: ['entity_type'],
        mode: 'or',
        operator: 'eq',
        values: ['Report', 'Note'],
      } as Filter;
      expect(testers.testEntityType(report, filter)).toEqual(true);

      filter = {
        key: ['entity_type'],
        mode: 'and',
        operator: 'eq',
        values: ['Report', 'Note'],
      } as Filter;
      expect(testers.testEntityType(report, filter)).toEqual(false);
    });

    it('should test positive for a stix object with matching filter, using type in extension', () => {
      let filter: Filter = {
        key: ['entity_type'],
        mode: 'and',
        operator: 'eq',
        values: ['Indicator'],
      } as Filter;
      expect(testers.testEntityType(stixWithExtType, filter)).toEqual(true);

      filter = {
        key: ['entity_type'],
        mode: 'or',
        operator: 'eq',
        values: ['Note', 'Report'],
      } as Filter;
      expect(testers.testEntityType(stixWithExtType, filter)).toEqual(false);
    });

    it('should test positive for a stix object with matching filter, using parent types', () => {
      let filter: Filter = {
        key: ['entity_type'],
        mode: 'and',
        operator: 'eq',
        values: ['Stix-Object', 'Stix-Core-Object', 'Stix-Domain-Object', 'Report'],
      } as Filter;
      expect(testers.testEntityType(report, filter)).toEqual(true);

      filter = {
        key: ['entity_type'],
        mode: 'and',
        operator: 'eq',
        values: ['Stix-Object', 'Stix-Cyber-Observable', 'Report'],
      } as Filter;
      expect(testers.testEntityType(report, filter)).toEqual(false);
    });
  });

  describe('by Indicator Types (key=indicator_types)', () => {
    const stixWithIndicatorTypes = stixIndicators[1];
    const stixWithoutIndicatorTypes = stixIndicators[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['indicator_types'],
        mode: 'and',
        operator: 'eq',
        values: ['unknown'],
      } as Filter;
      expect(testers.testIndicatorTypes(stixWithIndicatorTypes, filter)).toEqual(true);
      expect(testers.testIndicatorTypes(stixWithoutIndicatorTypes, filter)).toEqual(false);

      filter = {
        key: ['indicator_types'],
        mode: 'and',
        operator: 'eq',
        values: ['<some-id>', '<some-other-id>'],
      } as Filter;
      expect(testers.testIndicatorTypes(stixWithIndicatorTypes, filter)).toEqual(false);
      expect(testers.testIndicatorTypes(stixWithoutIndicatorTypes, filter)).toEqual(false);
    });
  });

  describe('by Report Types (key=report_types)', () => {
    const stixReportWithThreatReportTypes = stixReports[0];
    const stixIndicator = stixIndicators[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['report_types'],
        mode: 'or',
        operator: 'nil',
        values: [],
      } as Filter;
      expect(testers.testReportTypes(stixReportWithThreatReportTypes, filter)).toEqual(false);
      expect(testers.testReportTypes(stixIndicator, filter)).toEqual(true);

      filter = {
        key: ['report_types'],
        mode: 'and',
        operator: 'eq',
        values: ['<some-id>', '<some-other-id>'],
      } as Filter;
      expect(testers.testReportTypes(stixReportWithThreatReportTypes, filter)).toEqual(false);
      expect(testers.testReportTypes(stixIndicator, filter)).toEqual(false);

      filter = {
        key: ['report_types'],
        mode: 'and',
        operator: 'eq',
        values: ['threat-report'],
      } as Filter;
      expect(testers.testReportTypes(stixReportWithThreatReportTypes, filter)).toEqual(true);
      expect(testers.testReportTypes(stixIndicator, filter)).toEqual(false);
    });
  });

  describe('by Workflow (key=x_opencti_workflow_id)', () => {
    const reportWithWorkflow = stixReports[0];
    const reportWithoutWorkflow = stixIncidents[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['x_opencti_workflow_id'],
        mode: 'or',
        operator: 'eq',
        values: ['<some-id>', 'bd156107-1f9a-43df-9595-574c467e9e21'],
      } as Filter;
      expect(testers.testWorkflow(reportWithWorkflow, filter)).toEqual(true);
      expect(testers.testWorkflow(reportWithoutWorkflow, filter)).toEqual(false);

      filter = {
        key: ['createdBy'],
        mode: 'and',
        operator: 'eq',
        values: ['<some-id>', '<some-other-id>'],
      } as Filter;
      expect(testers.testWorkflow(reportWithWorkflow, filter)).toEqual(false);
      expect(testers.testWorkflow(reportWithoutWorkflow, filter)).toEqual(false);
    });

    it('should test has_changed with workflow attribute changed', () => {
      const filter: Filter = {
        key: ['x_opencti_workflow_id'],
        mode: 'or',
        operator: 'has_changed',
        values: [],
      } as Filter;
      const changeContext = { filterKey: 'x_opencti_workflow_id', eventContext: { changedAttributes: ['x_opencti_workflow_id', 'confidence'] } };
      expect(testers.testWorkflow(reportWithWorkflow, filter, changeContext)).toEqual(true);
      expect(testers.testWorkflow(reportWithoutWorkflow, filter, changeContext)).toEqual(true);
    });

    it('should test has_changed with workflow attribute NOT changed', () => {
      const filter: Filter = {
        key: ['x_opencti_workflow_id'],
        mode: 'or',
        operator: 'has_changed',
        values: [],
      } as Filter;
      const changeContext = { filterKey: 'x_opencti_workflow_id', eventContext: { changedAttributes: ['confidence', 'description'] } };
      expect(testers.testWorkflow(reportWithWorkflow, filter, changeContext)).toEqual(false);
      expect(testers.testWorkflow(reportWithoutWorkflow, filter, changeContext)).toEqual(false);
    });

    it('should test not_has_changed with workflow attribute changed', () => {
      const filter: Filter = {
        key: ['x_opencti_workflow_id'],
        mode: 'or',
        operator: 'not_has_changed',
        values: [],
      } as Filter;
      const changeContext = { filterKey: 'x_opencti_workflow_id', eventContext: { changedAttributes: ['x_opencti_workflow_id'] } };
      expect(testers.testWorkflow(reportWithWorkflow, filter, changeContext)).toEqual(false);
    });

    it('should test not_has_changed with workflow attribute NOT changed', () => {
      const filter: Filter = {
        key: ['x_opencti_workflow_id'],
        mode: 'or',
        operator: 'not_has_changed',
        values: [],
      } as Filter;
      const changeContext = { filterKey: 'x_opencti_workflow_id', eventContext: { changedAttributes: ['confidence'] } };
      expect(testers.testWorkflow(reportWithWorkflow, filter, changeContext)).toEqual(true);
    });
  });

  describe('by CreatedBy (key=createdBy)', () => {
    const stixWithCreatedBy = stixIndicators[0];
    const stixWithoutCreatedBy = stixIncidents[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['createdBy'],
        mode: 'or',
        operator: 'eq',
        values: ['<some-id>', 'identity--4f347cc9-4658-59ee-9707-134f434f9d1c'],
      } as Filter;
      expect(testers.testCreatedBy(stixWithCreatedBy, filter)).toEqual(true);
      expect(testers.testCreatedBy(stixWithoutCreatedBy, filter)).toEqual(false);

      filter = {
        key: ['createdBy'],
        mode: 'and',
        operator: 'eq',
        values: ['<some-id>', '<some-other-id>'],
      } as Filter;
      expect(testers.testCreatedBy(stixWithCreatedBy, filter)).toEqual(false);
      expect(testers.testCreatedBy(stixWithoutCreatedBy, filter)).toEqual(false);
    });
  });

  describe('by Creator (key=creator)', () => {
    const stixWithCreator = stixIndicators[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['creator'],
        mode: 'or',
        operator: 'eq',
        values: ['<some-id>', '88ec0c6a-13ce-5e39-b486-354fe4a7084f'],
      } as Filter;
      expect(testers.testCreator(stixWithCreator, filter)).toEqual(true);

      filter = {
        key: ['creator'],
        mode: 'and',
        operator: 'eq',
        values: ['<some-id>', '<some-other-id>'],
      } as Filter;
      expect(testers.testCreator(stixWithCreator, filter)).toEqual(false);
    });
  });

  describe('by Assignee (key=assigneeTo)', () => {
    // no assignee data in DATA-TEST-STIX2_v2.json, here is a local sample
    const stixWithAssignee = stixIncidents[0];
    const stixWithoutAssignee = stixReports[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['objectAssignee'],
        mode: 'and',
        operator: 'eq',
        values: ['88ec0c6a-13ce-5e39-b486-354fe4a7084f'],
      } as Filter;
      expect(testers.testAssignee(stixWithAssignee, filter)).toEqual(true);
      expect(testers.testIndicatorTypes(stixWithoutAssignee, filter)).toEqual(false);

      filter = {
        key: ['indicator_types'],
        mode: 'or',
        operator: 'eq',
        values: ['<some-id>', '<some-other-id>'],
      } as Filter;
      expect(testers.testIndicatorTypes(stixWithAssignee, filter)).toEqual(false);
      expect(testers.testIndicatorTypes(stixWithoutAssignee, filter)).toEqual(false);
    });
  });

  describe('by Labels (key=labelledBy)', () => {
    const stixWithLabel = stixIncidents[0];
    const stixWithoutLabel = stixReports[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['labelledBy'],
        mode: 'or',
        operator: 'eq',
        values: ['<some-label>', 'test-label'],
      } as Filter;
      expect(testers.testLabel(stixWithLabel, filter)).toEqual(true);
      expect(testers.testLabel(stixWithoutLabel, filter)).toEqual(false);

      filter = {
        key: ['labelledBy'],
        mode: 'and',
        operator: 'eq',
        values: ['<some-label>', '<some-other-label>'],
      } as Filter;
      expect(testers.testLabel(stixWithLabel, filter)).toEqual(false);
      expect(testers.testLabel(stixWithoutLabel, filter)).toEqual(false);
    });
  });

  describe('by Revoked (key=revoked)', () => {
    const stixWithRevoked = stixIndicators[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['revoked'],
        mode: 'or',
        operator: 'eq',
        values: ['true'],
      } as Filter;
      expect(testers.testRevoked(stixWithRevoked, filter)).toEqual(true);

      filter = {
        key: ['revoked'],
        mode: 'and',
        operator: 'eq',
        values: ['false'],
      } as Filter;
      expect(testers.testRevoked(stixWithRevoked, filter)).toEqual(false);
    });
  });

  describe('by Detection (key=x_opencti_detection)', () => {
    const stixWithDetection = stixIndicators[0];
    const stixWithoutDetection = stixReports[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['x_opencti_detection'],
        mode: 'or',
        operator: 'eq',
        values: ['true'],
      } as Filter;
      expect(testers.testDetection(stixWithDetection, filter)).toEqual(true);
      expect(testers.testDetection(stixWithoutDetection, filter)).toEqual(false);

      filter = {
        key: ['x_opencti_detection'],
        mode: 'and',
        operator: 'eq',
        values: ['false'],
      } as Filter;
      expect(testers.testDetection(stixWithDetection, filter)).toEqual(false);
      expect(testers.testDetection(stixWithoutDetection, filter)).toEqual(false);
    });
  });

  describe('by Score (key=x_opencti_score)', () => {
    const stixWithScore = stixIndicators[0];
    const stixWithoutScore = stixReports[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['x_opencti_score'],
        mode: 'or',
        operator: 'lt',
        values: ['75'],
      } as Filter;
      expect(testers.testScore(stixWithScore, filter)).toEqual(true);
      expect(testers.testScore(stixWithoutScore, filter)).toEqual(false);

      filter = {
        key: ['x_opencti_score'],
        mode: 'and',
        operator: 'lt',
        values: ['25'],
      } as Filter;
      expect(testers.testScore(stixWithScore, filter)).toEqual(false);
      expect(testers.testScore(stixWithoutScore, filter)).toEqual(false);
    });
  });

  describe('by Confidence (key=confidence)', () => {
    const stixWithConfidence75 = stixIndicators[0];
    const stixWithConfidence0 = stixIndicators[1];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['confidence'],
        mode: 'or',
        operator: 'gt',
        values: ['50'],
      } as Filter;
      expect(testers.testConfidence(stixWithConfidence75, filter)).toEqual(true);
      expect(testers.testConfidence(stixWithConfidence0, filter)).toEqual(false);

      filter = {
        key: ['confidence'],
        mode: 'and',
        operator: 'lt',
        values: ['50'],
      } as Filter;
      expect(testers.testConfidence(stixWithConfidence75, filter)).toEqual(false);
      expect(testers.testConfidence(stixWithConfidence0, filter)).toEqual(true);
    });
  });

  describe('by Pattern Type (key=pattern_type)', () => {
    const stixWithPatternType = stixIndicators[0];
    const stixWithoutPatternType = stixReports[0];

    it('should test positive for a stix object with matching filter', () => {
      const filter: Filter = {
        key: ['pattern_type'],
        mode: 'or',
        operator: 'eq',
        values: [stixWithPatternType.pattern_type],
      } as Filter;
      expect(testers.testPatternType(stixWithPatternType, filter)).toEqual(true);
    });

    it('should test negative for a stix object with no matching filter', () => {
      const filter: Filter = {
        key: ['pattern_type'],
        mode: 'or',
        operator: 'eq',
        values: [`${stixWithPatternType.pattern_type}-not-matching`],
      } as Filter;
      expect(testers.testPatternType(stixWithPatternType, filter)).toEqual(false);
    });

    it('should test negative for a stix object with no pattern type', () => {
      const filter: Filter = {
        key: ['pattern_type'],
        mode: 'or',
        operator: 'eq',
        values: ['anything'],
      } as Filter;
      expect(testers.testPatternType(stixWithoutPatternType, filter)).toEqual(false);
    });
  });

  describe('by Pattern (key=pattern)', () => {
    const stixWithPattern = stixIndicators[0];
    const stixWithoutPattern = stixReports[0];

    it('should test positive for a stix object with matching filter', () => {
      const filter: Filter = {
        key: ['pattern'],
        mode: 'or',
        operator: 'eq',
        values: [stixWithPattern.pattern],
      } as Filter;
      expect(testers.testPattern(stixWithPattern, filter)).toEqual(true);
    });

    it('should test negative for a stix object with no matching filter', () => {
      const filter: Filter = {
        key: ['pattern'],
        mode: 'or',
        operator: 'eq',
        values: [`${stixWithPattern.pattern}-not-matching`],
      } as Filter;
      expect(testers.testPattern(stixWithPattern, filter)).toEqual(false);
    });

    it('should test negative for a stix object with no pattern', () => {
      const filter: Filter = {
        key: ['pattern_type'],
        mode: 'or',
        operator: 'eq',
        values: ['anything'],
      } as Filter;
      expect(testers.testPattern(stixWithoutPattern, filter)).toEqual(false);
    });
  });

  describe('by Main Observable Type (key=x_opencti_main_observable_type)', () => {
    const stixWithMOT = stixIndicators[0];
    const stixWithoutMOT = stixReports[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['x_opencti_main_observable_type'],
        mode: 'or',
        operator: 'eq',
        values: ['Unknown'],
      } as Filter;
      expect(testers.testMainObservableType(stixWithMOT, filter)).toEqual(true);
      expect(testers.testMainObservableType(stixWithoutMOT, filter)).toEqual(false);

      filter = {
        key: ['x_opencti_main_observable_type'],
        mode: 'and',
        operator: 'eq',
        values: ['IPv4'],
      } as Filter;
      expect(testers.testMainObservableType(stixWithMOT, filter)).toEqual(false);
      expect(testers.testMainObservableType(stixWithoutMOT, filter)).toEqual(false);
    });
  });

  describe('by Object contains (key=objectContains)', () => {
    const stixWithObjectRefs = stixReports[0];
    const stixWithoutObjectRefs = stixIncidents[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['objectContains'],
        mode: 'or',
        operator: 'eq',
        values: ['<some-id>', 'incident--572ee294-04a6-548f-a091-a4502a44c342'],
      } as Filter;
      expect(testers.testObjectContains(stixWithObjectRefs, filter)).toEqual(true);
      expect(testers.testObjectContains(stixWithoutObjectRefs, filter)).toEqual(false);

      filter = {
        key: ['objectContains'],
        mode: 'and',
        operator: 'eq',
        values: ['<some-id>'],
      } as Filter;
      expect(testers.testObjectContains(stixWithObjectRefs, filter)).toEqual(false);
      expect(testers.testObjectContains(stixWithoutObjectRefs, filter)).toEqual(false);
    });
  });

  describe('by Severity (key=severity)', () => {
    const stixWithSeverity = stixIncidents[0];
    const stixWithoutSeverity = stixReports[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['severity'],
        mode: 'or',
        operator: 'eq',
        values: ['medium'],
      } as Filter;
      expect(testers.testSeverity(stixWithSeverity, filter)).toEqual(true);
      expect(testers.testSeverity(stixWithoutSeverity, filter)).toEqual(false);

      filter = {
        key: ['severity'],
        mode: 'and',
        operator: 'eq',
        values: ['low'],
      } as Filter;
      expect(testers.testSeverity(stixWithSeverity, filter)).toEqual(false);
      expect(testers.testSeverity(stixWithoutSeverity, filter)).toEqual(false);
    });
  });

  describe('by Priority (key=priority)', () => {
    const stixWithPriority = stixRfis[0];
    const stixWithoutPriority = stixReports[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['priority'],
        mode: 'or',
        operator: 'eq',
        values: ['p3', 'p4'],
      } as Filter;
      expect(testers.testPriority(stixWithPriority, filter)).toEqual(true);
      expect(testers.testPriority(stixWithoutPriority, filter)).toEqual(false);

      filter = {
        key: ['priority'],
        mode: 'and',
        operator: 'lt',
        values: ['p3'],
      } as Filter;
      expect(testers.testPriority(stixWithPriority, filter)).toEqual(false);
      expect(testers.testPriority(stixWithoutPriority, filter)).toEqual(false);
    });
  });

  describe('for Relationship', () => {
    const stixRelationship = stixRelationships[0];

    describe('by Relation from (key=fromId)', () => {
      it('should test positive for a stix object with matching filter', () => {
        let filter: Filter = {
          key: ['fromId'],
          mode: 'or',
          operator: 'eq',
          values: ['<some-id>', 'threat-actor--fd6b0e6f-96e0-568d-ba24-8a140d0428cd'],
        } as Filter;
        expect(testers.testRelationFrom(stixRelationship, filter)).toEqual(true);

        filter = {
          key: ['fromId'],
          mode: 'and',
          operator: 'eq',
          values: ['<some-id>'],
        } as Filter;
        expect(testers.testRelationFrom(stixRelationship, filter)).toEqual(false);
      });
    });

    describe('by Relation to (key=toId)', () => {
      it('should test positive for a stix object with matching filter', () => {
        let filter: Filter = {
          key: ['toId'],
          mode: 'or',
          operator: 'eq',
          values: ['<some-id>', 'grouping--e09ce86e-0bd0-5a09-a5e9-4ebd76b79bd4'],
        } as Filter;
        expect(testers.testRelationTo(stixRelationship, filter)).toEqual(true);

        filter = {
          key: ['toId'],
          mode: 'and',
          operator: 'eq',
          values: ['<some-id>'],
        } as Filter;
        expect(testers.testRelationTo(stixRelationship, filter)).toEqual(false);
      });
    });

    describe('by From Types (key=fromTypes)', () => {
      it('should test positive for a stix object with matching filter', () => {
        let filter: Filter = {
          key: ['fromTypes'],
          mode: 'or',
          operator: 'eq',
          values: ['<some-id>', 'Threat-Actor-Group'],
        } as Filter;
        expect(testers.testRelationFromTypes(stixRelationship, filter)).toEqual(true);

        filter = {
          key: ['fromTypes'],
          mode: 'and',
          operator: 'eq',
          values: ['<some-id>'],
        } as Filter;
        expect(testers.testRelationFromTypes(stixRelationship, filter)).toEqual(false);
      });
    });

    describe('by To Types (key=toTypes)', () => {
      it('should test positive for a stix object with matching filter', () => {
        let filter: Filter = {
          key: ['toTypes'],
          mode: 'or',
          operator: 'eq',
          values: ['<some-id>', 'Grouping'],
        } as Filter;
        expect(testers.testRelationToTypes(stixRelationship, filter)).toEqual(true);

        filter = {
          key: ['toTypes'],
          mode: 'and',
          operator: 'eq',
          values: ['<some-id>'],
        } as Filter;
        expect(testers.testRelationToTypes(stixRelationship, filter)).toEqual(false);
      });
    });
  });

  describe('for Sighting', () => {
    const stixSighting = stixSightings[0];

    describe('by Relation from (key=fromId)', () => {
      it('should test positive for a stix object with matching filter', () => {
        let filter: Filter = {
          key: ['fromId'],
          mode: 'or',
          operator: 'eq',
          values: ['<some-id>', 'indicator--4099edd7-1efd-54aa-9736-7bcd7219b78b'],
        } as Filter;
        expect(testers.testRelationFrom(stixSighting, filter)).toEqual(true);

        filter = {
          key: ['fromId'],
          mode: 'and',
          operator: 'eq',
          values: ['<some-id>'],
        } as Filter;
        expect(testers.testRelationFrom(stixSighting, filter)).toEqual(false);
      });
    });

    describe('by Relation to (key=toId)', () => {
      it('should test positive for a stix object with matching filter', () => {
        let filter: Filter = {
          key: ['toId'],
          mode: 'or',
          operator: 'eq',
          values: ['<some-id>', 'location--b8d0549f-de06-5ebd-a6e9-d31a581dba5d'],
        } as Filter;
        expect(testers.testRelationTo(stixSighting, filter)).toEqual(true);

        filter = {
          key: ['toId'],
          mode: 'and',
          operator: 'eq',
          values: ['<some-id>'],
        } as Filter;
        expect(testers.testRelationTo(stixSighting, filter)).toEqual(false);
      });
    });

    describe('by "From Types" (key=fromTypes)', () => {
      it('should test positive for a stix object with matching filter', () => {
        let filter: Filter = {
          key: ['fromTypes'],
          mode: 'or',
          operator: 'eq',
          values: ['<some-id>', 'Indicator'],
        } as Filter;
        expect(testers.testRelationFromTypes(stixSighting, filter)).toEqual(true);

        filter = {
          key: ['fromTypes'],
          mode: 'and',
          operator: 'eq',
          values: ['<some-id>'],
        } as Filter;
        expect(testers.testRelationFromTypes(stixSighting, filter)).toEqual(false);
      });
    });

    describe('by "To Types" (key=toTypes)', () => {
      it('should test positive for a stix object with matching filter', () => {
        let filter: Filter = {
          key: ['toTypes'],
          mode: 'or',
          operator: 'eq',
          values: ['<some-id>', 'Country'],
        } as Filter;
        expect(testers.testRelationToTypes(stixSighting, filter)).toEqual(true);

        filter = {
          key: ['toTypes'],
          mode: 'and',
          operator: 'eq',
          values: ['<some-id>'],
        } as Filter;
        expect(testers.testRelationToTypes(stixSighting, filter)).toEqual(false);
      });
    });
  });

  describe('by "Connected to / Direct" (key=connectedToId)', () => {
    const stixReport = stixReports[0];
    const stixSighting = stixSightings[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['connectedToId'],
        mode: 'or',
        operator: 'eq',
        values: ['<some-id>', 'f13cd64f-9268-4d77-9850-eb6fbe322463'],
      } as Filter;
      expect(testers.testConnectedTo(stixReport, filter)).toEqual(true);
      expect(testers.testConnectedTo(stixSighting, filter)).toEqual(false);

      filter = {
        key: ['connectedToId'],
        mode: 'and',
        operator: 'eq',
        values: ['<some-id>'],
      } as Filter;
      expect(testers.testConnectedTo(stixReport, filter)).toEqual(false);
      expect(testers.testConnectedTo(stixSighting, filter)).toEqual(false);
    });
  });

  describe('by "Connected to / Side Events" (key=connectedToId_sideEvents)', () => {
    const stixRelationship = stixRelationships[0];
    const stixSighting = stixSightings[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['connectedToId_sideEvents'],
        mode: 'or',
        operator: 'eq',
        values: ['<some-id>', 'threat-actor--fd6b0e6f-96e0-568d-ba24-8a140d0428cd'],
      } as Filter;
      expect(testers.testConnectedToSideEvents(stixRelationship, filter)).toEqual(true);

      filter = {
        key: ['connectedToId_sideEvents'],
        mode: 'or',
        operator: 'eq',
        values: ['<some-id>', 'location--b8d0549f-de06-5ebd-a6e9-d31a581dba5d'],
      } as Filter;
      expect(testers.testConnectedToSideEvents(stixSighting, filter)).toEqual(true);

      filter = {
        key: ['connectedToId_sideEvents'],
        mode: 'and',
        operator: 'eq',
        values: ['<some-id>'],
      } as Filter;
      expect(testers.testConnectedToSideEvents(stixRelationship, filter)).toEqual(false);
      expect(testers.testConnectedToSideEvents(stixSighting, filter)).toEqual(false);
    });
  });

  describe('by Representative (key=representative)', () => {
    const reportContainingTest = stixReports[0];
    const rfiEndingWithTest = stixRfis[0];
    const indicator = stixIndicators[0];
    const observableEqualTest = stixObservables[0];

    it('should test positive for a stix object with matching filter', () => {
      let filter: Filter = {
        key: ['representative'],
        mode: 'and',
        operator: 'eq',
        values: ['www.xolod-teplo.ru'],
      } as Filter;
      expect(testers.testRepresentative(indicator, filter)).toEqual(true);
      expect(testers.testRepresentative(observableEqualTest, filter)).toEqual(false);

      filter = {
        key: ['representative'],
        mode: 'and',
        operator: 'eq',
        values: ['www.xolod-teplo.ru', 'test'],
      } as Filter;
      expect(testers.testRepresentative(indicator, filter)).toEqual(false);
      expect(testers.testRepresentative(observableEqualTest, filter)).toEqual(false);

      filter = {
        key: ['representative'],
        mode: 'or',
        operator: 'eq',
        values: ['www.xolod-teplo.ru', 'test'],
      } as Filter;
      expect(testers.testRepresentative(indicator, filter)).toEqual(true);
      expect(testers.testRepresentative(observableEqualTest, filter)).toEqual(true);

      filter = {
        key: ['representative'],
        mode: 'and',
        operator: 'contains',
        values: ['test'],
      } as Filter;
      expect(testers.testRepresentative(reportContainingTest, filter)).toEqual(true);
      expect(testers.testRepresentative(rfiEndingWithTest, filter)).toEqual(true);
      expect(testers.testRepresentative(indicator, filter)).toEqual(false);
      expect(testers.testRepresentative(observableEqualTest, filter)).toEqual(true);

      filter = {
        key: ['representative'],
        mode: 'and',
        operator: 'ends_with',
        values: ['test'],
      } as Filter;
      expect(testers.testRepresentative(reportContainingTest, filter)).toEqual(false);
      expect(testers.testRepresentative(rfiEndingWithTest, filter)).toEqual(true);
      expect(testers.testRepresentative(indicator, filter)).toEqual(false);
      expect(testers.testRepresentative(observableEqualTest, filter)).toEqual(true);

      filter = {
        key: ['representative'],
        mode: 'and',
        operator: 'not_ends_with',
        values: ['test'],
      } as Filter;
      expect(testers.testRepresentative(reportContainingTest, filter)).toEqual(true);
      expect(testers.testRepresentative(rfiEndingWithTest, filter)).toEqual(false);
      expect(testers.testRepresentative(indicator, filter)).toEqual(true);
      expect(testers.testRepresentative(observableEqualTest, filter)).toEqual(false);

      filter = {
        key: ['representative'],
        mode: 'and',
        operator: 'starts_with',
        values: ['Disco Team'],
      } as Filter;
      expect(testers.testRepresentative(stixRelationships[0], filter)).toEqual(true);
      expect(testers.testRepresentative(rfiEndingWithTest, filter)).toEqual(false);
      expect(testers.testRepresentative(observableEqualTest, filter)).toEqual(false);
    });
  });

  describe('by PIR Score (key=x_opencti_score)', () => {
    const stixWithoutPir = stixMalwares[0];
    const stixWithNotMatchingPir = stixMalwares[1];
    const stixWithMatchingPirButLowScore = stixMalwares[2];
    const stixWithMatchingPirAndHighScore = stixMalwares[3];

    it('should test positive for a stix object with matching pir and score, and false otherwise', () => {
      const filter: Filter = {
        key: ['pir_score'],
        values: [
          {
            key: 'score',
            values: ['50'],
            operator: 'gt',
          },
          {
            key: 'pir_ids',
            values: [
              '0481ef01-b2a5-4001-a3d1-6110dc579e2a',
              '12345678-1234-1234-1234-123456789012',
            ],
          },
        ],
      } as Filter;

      expect(testers.testPirScore(stixWithoutPir, filter)).toEqual(false);
      expect(testers.testPirScore(stixWithNotMatchingPir, filter)).toEqual(false);
      expect(testers.testPirScore(stixWithMatchingPirButLowScore, filter)).toEqual(false);
      expect(testers.testPirScore(stixWithMatchingPirAndHighScore, filter)).toEqual(true);
    });

    it('should test positive for a stix object with matching score when no PIR is selected', () => {
      const filter: Filter = {
        key: ['pir_score'],
        values: [
          {
            key: 'score',
            values: ['50'],
            operator: 'gt',
          },
          {
            key: 'pir_ids',
            values: [],
          },
        ],
      } as Filter;

      expect(testers.testPirScore(stixWithoutPir, filter)).toEqual(false);
      expect(testers.testPirScore(stixWithNotMatchingPir, filter)).toEqual(false);
      expect(testers.testPirScore(stixWithMatchingPirButLowScore, filter)).toEqual(true);
      expect(testers.testPirScore(stixWithMatchingPirAndHighScore, filter)).toEqual(true);
    });
  });

  describe('by description (key=description)', () => {
    const stixWithoutCMSTAR = stixIndicators[0];
    const stixWithCMSTAR = stixIndicators[1];
    const stixObservableWithDescription = stixObservables[0];
    const stixSightingWithoutDescription = stixSightings[0];

    it('should test valid for a filter with the contains operator', () => {
      const filter: Filter = {
        key: ['description'],
        mode: 'or',
        operator: 'contains',
        values: ['CMST'],
      } as Filter;
      const filter2: Filter = {
        key: ['description'],
        mode: 'or',
        operator: 'contains',
        values: ['CMSTAR test'],
      } as Filter;
      expect(testers.testDescription(stixWithCMSTAR, filter)).toEqual(true);
      expect(testers.testDescription(stixWithoutCMSTAR, filter)).toEqual(false);
      expect(testers.testDescription(stixWithCMSTAR, filter2)).toEqual(false);
    });

    it('should test valid for a filter with the not_contains operator', () => {
      const filter: Filter = {
        key: ['description'],
        mode: 'or',
        operator: 'not_contains',
        values: ['CMST'],
      } as Filter;
      expect(testers.testDescription(stixWithCMSTAR, filter)).toEqual(false);
      expect(testers.testDescription(stixWithoutCMSTAR, filter)).toEqual(true);
    });

    it('should test valid for a filter with the search operator', () => {
      const filter1: Filter = {
        key: ['description'],
        mode: 'or',
        operator: 'contains',
        values: ['CMST'],
      } as Filter;
      const filter2: Filter = {
        key: ['description'],
        mode: 'or',
        operator: 'search',
        values: ['CMSTAR test'],
      } as Filter;
      expect(testers.testDescription(stixWithCMSTAR, filter1)).toEqual(true);
      expect(testers.testDescription(stixWithoutCMSTAR, filter1)).toEqual(false);
      expect(testers.testDescription(stixWithCMSTAR, filter2)).toEqual(true);
    });

    it('should test valid for a filter with the nil operator', () => {
      const filter: Filter = {
        key: ['description'],
        mode: 'or',
        operator: 'nil',
        values: [],
      } as Filter;
      expect(testers.testDescription(stixWithCMSTAR, filter)).toEqual(false);
      expect(testers.testDescription(stixObservableWithDescription, filter)).toEqual(false);
      expect(testers.testDescription(stixSightingWithoutDescription, filter)).toEqual(true);
    });
  });

  describe('by SSVC attributes', () => {
    describe('Exploitation (key=x_opencti_ssvc_exploitation)', () => {
      const stixWithDirectField = { x_opencti_ssvc_exploitation: 'active' };
      const stixWithExtensionField = { extensions: { [STIX_EXT_OCTI]: { ssvc_exploitation: 'proof_of_concept' } } };
      const stixWithoutField = { extensions: { [STIX_EXT_OCTI]: {} } };

      it('should test positive for a stix object with matching filter using the direct field', () => {
        const filter: Filter = {
          key: ['x_opencti_ssvc_exploitation'],
          mode: 'or',
          operator: 'eq',
          values: ['active'],
        } as Filter;
        expect(testers.testSsvcExploitation(stixWithDirectField, filter)).toEqual(true);
        expect(testers.testSsvcExploitation(stixWithoutField, filter)).toEqual(false);
      });

      it('should test positive for a stix object with matching filter using the extension fallback field', () => {
        const filter: Filter = {
          key: ['x_opencti_ssvc_exploitation'],
          mode: 'or',
          operator: 'eq',
          values: ['proof_of_concept'],
        } as Filter;
        expect(testers.testSsvcExploitation(stixWithExtensionField, filter)).toEqual(true);
      });

      it('should test negative for a stix object with no matching filter', () => {
        const filter: Filter = {
          key: ['x_opencti_ssvc_exploitation'],
          mode: 'or',
          operator: 'eq',
          values: ['none'],
        } as Filter;
        expect(testers.testSsvcExploitation(stixWithDirectField, filter)).toEqual(false);
        expect(testers.testSsvcExploitation(stixWithExtensionField, filter)).toEqual(false);
      });
    });

    describe('Automatable (key=x_opencti_ssvc_automatable)', () => {
      const stixWithDirectField = { x_opencti_ssvc_automatable: 'yes' };
      const stixWithExtensionField = { extensions: { [STIX_EXT_OCTI]: { ssvc_automatable: 'no' } } };
      const stixWithoutField = { extensions: { [STIX_EXT_OCTI]: {} } };

      it('should test positive for a stix object with matching filter using the direct field', () => {
        const filter: Filter = {
          key: ['x_opencti_ssvc_automatable'],
          mode: 'or',
          operator: 'eq',
          values: ['yes'],
        } as Filter;
        expect(testers.testSsvcAutomatable(stixWithDirectField, filter)).toEqual(true);
        expect(testers.testSsvcAutomatable(stixWithoutField, filter)).toEqual(false);
      });

      it('should test positive for a stix object with matching filter using the extension fallback field', () => {
        const filter: Filter = {
          key: ['x_opencti_ssvc_automatable'],
          mode: 'or',
          operator: 'eq',
          values: ['no'],
        } as Filter;
        expect(testers.testSsvcAutomatable(stixWithExtensionField, filter)).toEqual(true);
      });

      it('should test negative for a stix object with no matching filter', () => {
        const filter: Filter = {
          key: ['x_opencti_ssvc_automatable'],
          mode: 'or',
          operator: 'eq',
          values: ['yes'],
        } as Filter;
        expect(testers.testSsvcAutomatable(stixWithExtensionField, filter)).toEqual(false);
      });
    });

    describe('Technical Impact (key=x_opencti_ssvc_technical_impact)', () => {
      const stixWithDirectField = { x_opencti_ssvc_technical_impact: 'total' };
      const stixWithExtensionField = { extensions: { [STIX_EXT_OCTI]: { ssvc_technical_impact: 'partial' } } };
      const stixWithoutField = { extensions: { [STIX_EXT_OCTI]: {} } };

      it('should test positive for a stix object with matching filter using the direct field', () => {
        const filter: Filter = {
          key: ['x_opencti_ssvc_technical_impact'],
          mode: 'or',
          operator: 'eq',
          values: ['total'],
        } as Filter;
        expect(testers.testSsvcTechnicalImpact(stixWithDirectField, filter)).toEqual(true);
        expect(testers.testSsvcTechnicalImpact(stixWithoutField, filter)).toEqual(false);
      });

      it('should test positive for a stix object with matching filter using the extension fallback field', () => {
        const filter: Filter = {
          key: ['x_opencti_ssvc_technical_impact'],
          mode: 'or',
          operator: 'eq',
          values: ['partial'],
        } as Filter;
        expect(testers.testSsvcTechnicalImpact(stixWithExtensionField, filter)).toEqual(true);
      });

      it('should test negative for a stix object with no matching filter', () => {
        const filter: Filter = {
          key: ['x_opencti_ssvc_technical_impact'],
          mode: 'or',
          operator: 'eq',
          values: ['total'],
        } as Filter;
        expect(testers.testSsvcTechnicalImpact(stixWithExtensionField, filter)).toEqual(false);
      });
    });
  });

  describe('by Closing reason (key=x_opencti_closing_reason)', () => {
    const stixClosed = { extensions: { [STIX_EXT_OCTI]: { closing_reason: 'false-positive' } } };
    const stixOpen = { extensions: { [STIX_EXT_OCTI]: {} } };

    it('should test positive for a stix object with a matching closing reason', () => {
      const filter: Filter = {
        key: ['x_opencti_closing_reason'],
        mode: 'or',
        operator: 'eq',
        values: ['false-positive', 'duplicate'],
      } as Filter;
      expect(testers.testClosingReason(stixClosed, filter)).toEqual(true);
      expect(testers.testClosingReason(stixOpen, filter)).toEqual(false);
    });

    it('should test positive for a stix object without closing reason on nil', () => {
      const filter: Filter = {
        key: ['x_opencti_closing_reason'],
        mode: 'or',
        operator: 'nil',
        values: [],
      } as Filter;
      expect(testers.testClosingReason(stixOpen, filter)).toEqual(true);
      expect(testers.testClosingReason(stixClosed, filter)).toEqual(false);
    });
  });

  describe('by Coverage information (key=coverage_information)', () => {
    // has-covered relationship: scores in x_opencti_coverage
    const hasCovered = {
      type: 'relationship',
      relationship_type: 'has-covered',
      x_opencti_coverage: [{ name: 'detection', score: 15 }, { name: 'prevention', score: 80 }],
    };
    // security coverage result: scores in coverage
    const securityCoverageResult = {
      type: 'security-coverage-result',
      coverage: [{ name: 'Detection', score: 90 }],
    };
    const withoutCoverage = { type: 'relationship', relationship_type: 'has-covered' };
    const coverageFilter = (subFilters: { key: string; values: string[]; operator?: string }[], operator = 'eq') => ({
      key: ['coverage_information'],
      mode: 'or',
      operator,
      values: subFilters,
    } as unknown as Filter);

    it('should match a has-covered with a coverage name and score on the same element', () => {
      const filter = coverageFilter([
        { key: 'coverage_name', values: ['detection'], operator: 'eq' },
        { key: 'coverage_score', values: ['20'], operator: 'lt' },
      ]);
      expect(testers.testCoverageInformation(hasCovered, filter)).toEqual(true);
      expect(testers.testCoverageInformation(withoutCoverage, filter)).toEqual(false);
    });

    it('should not match when the name and the score match on different elements', () => {
      // detection is 15 and prevention is 80: no single element has detection > 50
      const filter = coverageFilter([
        { key: 'coverage_name', values: ['detection'], operator: 'eq' },
        { key: 'coverage_score', values: ['50'], operator: 'gt' },
      ]);
      expect(testers.testCoverageInformation(hasCovered, filter)).toEqual(false);
    });

    it('should match a security coverage result on its coverage key, case insensitive on the name', () => {
      const filter = coverageFilter([
        { key: 'coverage_name', values: ['detection'], operator: 'eq' },
        { key: 'coverage_score', values: ['80'], operator: 'gte' },
      ]);
      expect(testers.testCoverageInformation(securityCoverageResult, filter)).toEqual(true);
    });

    it('should match any coverage element with a score sub-filter only', () => {
      const filter = coverageFilter([{ key: 'coverage_score', values: ['70'], operator: 'gt' }]);
      expect(testers.testCoverageInformation(hasCovered, filter)).toEqual(true);
      expect(testers.testCoverageInformation(securityCoverageResult, filter)).toEqual(true);
    });

    it('should not filter when no sub-filter has a value', () => {
      const filter = coverageFilter([{ key: 'coverage_name', values: [] }, { key: 'coverage_score', values: [] }]);
      expect(testers.testCoverageInformation(hasCovered, filter)).toEqual(true);
      expect(testers.testCoverageInformation(withoutCoverage, filter)).toEqual(true);
    });

    it('should never match an unknown sub-filter or an unsupported operator', () => {
      expect(testers.testCoverageInformation(hasCovered, coverageFilter([{ key: 'unknown', values: ['15'] }]))).toEqual(false);
      expect(testers.testCoverageInformation(hasCovered, coverageFilter([{ key: 'coverage_score', values: ['15'] }], 'not_eq'))).toEqual(false);
    });

    it('should test nil and not_nil on the coverage list', () => {
      expect(testers.testCoverageInformation(withoutCoverage, coverageFilter([], 'nil'))).toEqual(true);
      expect(testers.testCoverageInformation(hasCovered, coverageFilter([], 'nil'))).toEqual(false);
      expect(testers.testCoverageInformation(hasCovered, coverageFilter([], 'not_nil'))).toEqual(true);
      expect(testers.testCoverageInformation(withoutCoverage, coverageFilter([], 'not_nil'))).toEqual(false);
    });

    it('should test has_changed and not_has_changed on an update event', () => {
      const changed = { filterKey: 'coverage_information', eventContext: { changedAttributes: ['coverage_information'] } };
      const notChanged = { filterKey: 'coverage_information', eventContext: { changedAttributes: ['description'] } };
      expect(testers.testCoverageInformation(hasCovered, coverageFilter([], 'has_changed'), changed)).toEqual(true);
      expect(testers.testCoverageInformation(hasCovered, coverageFilter([], 'has_changed'), notChanged)).toEqual(false);
      expect(testers.testCoverageInformation(hasCovered, coverageFilter([], 'not_has_changed'), changed)).toEqual(false);
      expect(testers.testCoverageInformation(hasCovered, coverageFilter([], 'not_has_changed'), notChanged)).toEqual(true);
    });

    it('should test has_changed on a creation event, depending on the presence of scores', () => {
      const creation = { filterKey: 'coverage_information', eventContext: { changedAttributes: [], isCreation: true } };
      expect(testers.testCoverageInformation(hasCovered, coverageFilter([], 'has_changed'), creation)).toEqual(true);
      expect(testers.testCoverageInformation(withoutCoverage, coverageFilter([], 'has_changed'), creation)).toEqual(false);
    });

    it('should not match has_changed without an event', () => {
      expect(testers.testCoverageInformation(hasCovered, coverageFilter([], 'has_changed'))).toEqual(false);
      expect(testers.testCoverageInformation(hasCovered, coverageFilter([], 'not_has_changed'))).toEqual(true);
    });
  });

  describe.each([
    { key: 'coverage_last_result', tester: testers.testCoverageLastResult },
    { key: 'coverage_valid_from', tester: testers.testCoverageValidFrom },
    { key: 'coverage_valid_to', tester: testers.testCoverageValidTo },
  ])('by Security Coverage Result date (key=$key)', ({ key, tester }) => {
    const NOW = '2026-12-17T12:00:00.000Z';
    const stixRecent = { type: 'security-coverage-result', [key]: '2026-12-15T10:00:00.000Z' };
    const stixOld = { type: 'security-coverage-result', [key]: '2025-01-01T00:00:00.000Z' };
    // an empty date is null in the stored entity, and the converter exports it as is
    const stixNull = { type: 'security-coverage-result', [key]: null };
    const stixWithout = { type: 'security-coverage-result' };
    const dateFilter = (operator: string, values: string[] = [], mode = 'or') => ({ key: [key], mode, operator, values } as Filter);

    beforeEach(() => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date(NOW));
    });
    afterEach(() => {
      vi.useRealTimers();
    });

    it('should compare to an absolute date', () => {
      expect(tester(stixRecent, dateFilter('gt', ['2026-01-01T00:00:00.000Z']))).toEqual(true);
      expect(tester(stixOld, dateFilter('gt', ['2026-01-01T00:00:00.000Z']))).toEqual(false);
      expect(tester(stixOld, dateFilter('lt', ['2026-01-01T00:00:00.000Z']))).toEqual(true);
      expect(tester(stixWithout, dateFilter('gt', ['2026-01-01T00:00:00.000Z']))).toEqual(false);
      expect(tester(stixNull, dateFilter('lt', ['2026-01-01T00:00:00.000Z']))).toEqual(false);
    });

    it('should compare to a relative date', () => {
      expect(tester(stixRecent, dateFilter('gte', ['now-7d']))).toEqual(true);
      expect(tester(stixOld, dateFilter('gte', ['now-7d']))).toEqual(false);
      expect(tester(stixOld, dateFilter('lt', ['now-7d']))).toEqual(true);
    });

    it('should test a date within a range, bounds included', () => {
      expect(tester(stixRecent, dateFilter('within', ['now-7d', 'now']))).toEqual(true);
      expect(tester(stixOld, dateFilter('within', ['now-7d', 'now']))).toEqual(false);
      expect(tester(stixWithout, dateFilter('within', ['now-7d', 'now']))).toEqual(false);
      expect(tester(stixRecent, dateFilter('within', ['2026-12-15T10:00:00.000Z', '2026-12-15T10:00:00.000Z']))).toEqual(true);
    });

    it('should test an empty date with nil and not_nil', () => {
      expect(tester(stixWithout, dateFilter('nil'))).toEqual(true);
      expect(tester(stixNull, dateFilter('nil'))).toEqual(true);
      expect(tester(stixRecent, dateFilter('nil'))).toEqual(false);
      expect(tester(stixWithout, dateFilter('not_nil'))).toEqual(false);
      expect(tester(stixNull, dateFilter('not_nil'))).toEqual(false);
      expect(tester(stixRecent, dateFilter('not_nil'))).toEqual(true);
    });

    it('should test has_changed and not_has_changed with the changed attributes of the event', () => {
      const changed = { filterKey: key, eventContext: { changedAttributes: [key, 'description'] } };
      const notChanged = { filterKey: key, eventContext: { changedAttributes: ['description'] } };
      expect(tester(stixRecent, dateFilter('has_changed'), changed)).toEqual(true);
      expect(tester(stixRecent, dateFilter('has_changed'), notChanged)).toEqual(false);
      expect(tester(stixRecent, dateFilter('not_has_changed'), changed)).toEqual(false);
      expect(tester(stixRecent, dateFilter('not_has_changed'), notChanged)).toEqual(true);
    });
  });

  describe('by has-covered last result date (key=coverage_last_result)', () => {
    const dateFilter = (operator: string, values: string[] = []) => ({ key: ['coverage_last_result'], mode: 'or', operator, values } as Filter);
    // a has-covered relationship exports its last result date as x_opencti_coverage_last_result (#20949)
    const hasCovered = { type: 'relationship', relationship_type: 'has-covered', x_opencti_coverage_last_result: '2026-12-15T10:00:00.000Z' };
    const hasCoveredWithout = { type: 'relationship', relationship_type: 'has-covered' };

    it('should compare the last result date of a has-covered', () => {
      expect(testers.testCoverageLastResult(hasCovered, dateFilter('gt', ['2026-12-01T00:00:00.000Z']))).toEqual(true);
      expect(testers.testCoverageLastResult(hasCovered, dateFilter('lt', ['2026-12-01T00:00:00.000Z']))).toEqual(false);
      expect(testers.testCoverageLastResult(hasCoveredWithout, dateFilter('gt', ['2026-12-01T00:00:00.000Z']))).toEqual(false);
    });

    it('should test an empty last result date of a has-covered with nil', () => {
      expect(testers.testCoverageLastResult(hasCoveredWithout, dateFilter('nil'))).toEqual(true);
      expect(testers.testCoverageLastResult(hasCovered, dateFilter('nil'))).toEqual(false);
    });

    it('should test has_changed on the last result date of a has-covered', () => {
      const changed = { filterKey: 'coverage_last_result', eventContext: { changedAttributes: ['coverage_last_result'] } };
      expect(testers.testCoverageLastResult(hasCovered, dateFilter('has_changed'), changed)).toEqual(true);
    });
  });
});

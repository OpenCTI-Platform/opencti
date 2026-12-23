/**
 * Expected count of event by type is declared here.
 *
 * When doing any changes numbers in this file, please check that all services run without error on Drone.
 * - opencti-raw-start
 * - opencti-live-start
 * - opencti-direct-start
 * - opencti-restore-start
 *
 * If there is some missing entries, you can check txt files in test-result folder.
 */
import { VOCABULARY_NUMBERS } from '../11-sync/sync-utils';

export const testCreatedCounter: Record<string, number> = {};
// Includes 1 created and deleted by the has-covered cleanup tests of securityCoverage-utils-test
testCreatedCounter.artifact = 5;
// 2 created by ingestionDeduplication-test (an import, then the same import after the deletion), +1 sub-technique created and deleted by attackPattern-test (x_mitre_id)
// 2 created and deleted by killChainPhase-merge-test
// +2 created and deleted by middleware-test (renames keeping aliases)
// Includes 23 created and deleted by the has-covered cleanup tests of securityCoverage-utils-test
// 6 created and deleted by securityCoverage-results-filters-test (5) and vocabulary-coverage-usages-test (1) (tested entities)
// +1 created and deleted by securityCoverage-domain-test (covered entities scoped to one result)
// +1 by change-type-test (opencti#3571)
// +2 by change-type-inferences-test (opencti#3571)
// +1 by change-type-preview-test (opencti#3571)
// +1 by cross-type-merge-test (opencti#3571)
testCreatedCounter['attack-pattern'] = 67;
// 2 created and deleted by upsert-limit-dates-test
// Includes 1 created and deleted by the has-covered cleanup tests of securityCoverage-utils-test
// +1 by change-type-test (opencti#3571)
// +1 by change-type-inferences-test (opencti#3571)
// +1 by change-type-preview-test (opencti#3571)
// +1 by cross-type-merge-test (opencti#3571)
testCreatedCounter.campaign = 16; // 3 by the status distribution tests of stixCoreObject-test
// 3 created by workflow-closing-reason-test merge and external status write cases
testCreatedCounter['case-incident'] = 23;
// 38 case-rfi and 1 case-rft created by the request access workflow tests (requestAccess-test, requestAccess-domain-test, workflow-test)
testCreatedCounter['case-rfi'] = 47;
testCreatedCounter['case-rft'] = 3; // includes 1 by workflow-migration-test (case on a legacy status)
// 2 created and deleted by stixCoreObject-test (regardingOf on publishes)
testCreatedCounter.channel = 3;
// +1 by change-type-test (opencti#3571)
// +1 by change-type-preview-test (opencti#3571)
// +1 by cross-type-merge-test (opencti#3571)
testCreatedCounter['course-of-action'] = 7;
testCreatedCounter.credential = 1;
testCreatedCounter['data-component'] = 2;
testCreatedCounter['data-source'] = 2;
testCreatedCounter['domain-name'] = 2; // created and deleted by stixCyberObservable-test (indicator returned on creation)
testCreatedCounter.directory = 3; // created and deleted by stixRefRelationships-test
testCreatedCounter['email-addr'] = 1;
testCreatedCounter.event = 2;
testCreatedCounter['external-reference'] = 18; // includes 1 created and deleted by publicDashboard-test (reference on an import file)
testCreatedCounter.feedback = 2;
// +3 by change-type-test (opencti#3571)
testCreatedCounter.file = 14;
testCreatedCounter.grouping = 2;
testCreatedCounter.iccid = 4;
// Includes 1 created and deleted by stixCoreObject-test, 1 by stixRelationship-test and 1 by publicDashboard-test (time series breakdown),
// and 2 by ingestionDeduplication-domain-test (authors of imported malware)
// Includes 1 created and deleted by the has-covered cleanup tests of securityCoverage-utils-test (author of a created-by test)
// Includes 1 by the status distribution tests of stixCoreObject-test
// Includes 1 by dataTableView-attributes-test (an author the green user cannot read)
// Includes 2 created and deleted by the investigation status tests of investigation-enrichment-test (authors of an enriched entity)
// +7 by change-type-inferences-test (opencti#3571)
testCreatedCounter.identity = 75;
testCreatedCounter.imei = 3;
testCreatedCounter.imsi = 1;
testCreatedCounter.incident = 9; // 2 created and deleted by upsert-limit-dates-test
// Includes 1 created and deleted by markingDefinition-test (OASIS TLP 2.0 RED id)
// Includes 1 created and deleted by stixCyberObservable-test (indicator returned on creation)
// Includes 1 created and deleted by rule-component-test (indicator based on an IPv4)
// +7 by change-type-inferences-test (opencti#3571)
// +1 by change-type-preview-test (opencti#3571)
testCreatedCounter.indicator = 75;
testCreatedCounter.infrastructure = 1;
// Counts for:
// - 2 created and deleted by enrichment-liveness-test
// - 1 created and deleted by stixRelationship-test (time series breakdown)
// - 2 created and deleted by upsert-limit-dates-test
// - 4 created and deleted by the has-covered cleanup tests of securityCoverage-utils-test
// - 9 created and deleted by the investigation status tests of investigation-enrichment-test
// +2 by change-type-test (opencti#3571)
// +1 by change-type-preview-test (opencti#3571)
// +5 by cross-type-merge-test (opencti#3571)
// +1 by absorbed-entities-test (opencti#3571)
testCreatedCounter['intrusion-set'] = 79;
// 1 created and deleted by stixCyberObservable-test (network traffic deduplication)
// 1 created and deleted by rule-component-test (observable an indicator is based on)
testCreatedCounter['ipv4-addr'] = 3;
// Counts for:
// - 1 created and deleted by form-submission-test
// - 3 created and deleted by killChainPhase-import-test
// - 3 created by the data files the tests load (kill_chain_phases of their objects), never deleted
// - 2 created by killChainPhase-merge-test (1 merged into the other, which is then deleted)
// - 1 created and deleted by dataTableView-attributes-test
testCreatedCounter['kill-chain-phase'] = 10;
// Counts for:
// - 3 created and deleted by investigation-enrichment-test
// - 3 created and deleted by label-import-test
// - 3 created and deleted by stixCoreObject-test (time series breakdown)
// - 14 created and deleted by the config preset import tests (apply 12, cache 1, paging 1)
// - 1 created and deleted by draftWorkspace-copy-race-test
// - 39 created by label-merge-test (21 deleted, the others merged) and 6 created and deleted by meta-ref-bulk-test
testCreatedCounter.label = 84;
testCreatedCounter.language = 1;
// Includes 1 created and deleted by publicDashboard-test (time series breakdown)
// and 3 created and deleted by country-alias-duplicate-test
// +1 by change-type-test (opencti#3571)
// +2 by change-type-inferences-test (opencti#3571)
// +2 by change-type-preview-test (opencti#3571)
// +1 by cross-type-merge-test (opencti#3571)
testCreatedCounter.location = 32;
testCreatedCounter['mac-addr'] = 1;
testCreatedCounter['media-content'] = 1; // created and deleted by stixCoreObject-test (regardingOf on publishes)
// Includes 2 created and deleted by form-submission-test (a verified form import, an existing one left as it is),
// 2 by stixRelationship-test and 1 by publicDashboard-test (time series breakdown), and 5 by ingestionDeduplication-domain-test,
// and 2 by upsert-limit-dates-test, and 1 by the investigation status tests of investigation-enrichment-test
// and 2 by dataTableView-attributes-test
// +13 by change-type-test (opencti#3571)
// Includes 1 created and deleted by manipulate-knowledge-component-test (creator)
// +3 by change-type-inferences-test (opencti#3571)
// +6 by change-type-preview-test (opencti#3571)
// +16 by cross-type-merge-test (opencti#3571)
// +10 by absorbed-entities-test (opencti#3571)
// +3 by stop-redirect-test (opencti#3571)
// +22 by label-merge-test (1 merged) and +8 by meta-ref-bulk-test, all deleted
testCreatedCounter.malware = 166;
testCreatedCounter['malware-analysis'] = 3;
testCreatedCounter['marking-definition'] = 29;
testCreatedCounter.narrative = 1;
// 1 created and deleted by stixCyberObservable-test (network traffic deduplication)
testCreatedCounter['network-traffic'] = 2;
// +10 by change-type-test (opencti#3571)
// +1 by change-type-inferences-test (opencti#3571)
// +3 by change-type-preview-test (opencti#3571)
// +7 by cross-type-merge-test (opencti#3571)
// +1 by absorbed-entities-test (opencti#3571)
testCreatedCounter.note = 29;
// 1 in the dataset + 2 created by observedData-domain-test
testCreatedCounter['observed-data'] = 3;
testCreatedCounter.opinion = 5;
testCreatedCounter.persona = 1;
testCreatedCounter['phone-number'] = 2;
testCreatedCounter['ssh-key'] = 1;
// Includes 5 created and deleted by stixRelationship-test, and 1 created by publicDashboard-test, deleted with its target (time series breakdown)
// Includes 40 created by the has-covered cleanup tests of securityCoverage-utils-test (uses, targets and has-covered), 13 of them deleted
// 6 has-covered created by securityCoverage-results-filters-test (5) and vocabulary-coverage-usages-test (1), deleted with their targets
// +1 subtechnique-of created by attackPattern-test, removed with its sub-technique
// +1 publishes created by stixCoreObject-test (regardingOf on publishes), removed with its channel
// +3 has-covered created by securityCoverage-domain-test (covered entities scoped to one result), removed in cascade with their security coverage result
// +1 based-on created by stixCyberObservable-test (indicator returned on creation), removed with its indicator
// +1 uses created by the investigation status tests of investigation-enrichment-test, removed with its intrusion set
// +1 based-on created by rule-component-test, removed with its indicator
// +47 by change-type-test (opencti#3571)
// +24 by change-type-inferences-test (opencti#3571)
// +32 by change-type-preview-test (opencti#3571)
// +79 by cross-type-merge-test (opencti#3571)
// +2 by absorbed-entities-test (opencti#3571)
testCreatedCounter.relationship = 393;
// Includes 11 created and deleted by stixCoreObject-test and 5 by publicDashboard-test (time series breakdown), and 1 by audit-test (audits breakdown)
// Plus 3 created and deleted by workflow-entity-write-test
// Includes 5 created and deleted by the has-covered cleanup tests of securityCoverage-utils-test
// 2 by securityCoverage-results-filters-test and vocabulary-coverage-usages-test
// Plus 1 created and deleted by securityCoverage-domain-test (second covered entity, covered entities scoped to one result)
// Plus 1 created and deleted by workflow-reset-authorized-members-test
// +10 by change-type-test (opencti#3571)
// +7 by change-type-preview-test (opencti#3571)
// +8 by cross-type-merge-test (opencti#3571)
testCreatedCounter.report = 117;
// +7 by change-type-inferences-test (opencti#3571)
testCreatedCounter.sighting = 17; // 3 created and deleted by relations-deduplication-test, 2 by the status distribution tests of stixCoreObject-test
// 1 created and deleted by stixCyberObservable-test (software purl)
testCreatedCounter.software = 3;
testCreatedCounter.task = 1;
// +7 by change-type-test (opencti#3571)
// +3 by change-type-inferences-test (opencti#3571)
// +3 by change-type-preview-test (opencti#3571)
// +9 by cross-type-merge-test (opencti#3571)
testCreatedCounter['threat-actor'] = 58; // 3 created and deleted by upsert-limit-dates-test
// +3 by change-type-test (opencti#3571)
// +4 by change-type-inferences-test (opencti#3571)
// +1 by change-type-preview-test (opencti#3571)
// +12 by cross-type-merge-test (opencti#3571)
// +5 by absorbed-entities-test (opencti#3571)
testCreatedCounter.tool = 30;
testCreatedCounter['tracking-number'] = 1;
// Counts for:
// - 3 created and deleted by vocabulary-import-test
// - 2 created and deleted by stixCoreObject-test (time series breakdown of a vocabulary value with an uppercase indexed form)
testCreatedCounter.vocabulary = VOCABULARY_NUMBERS + 5;
// 1 created and deleted by ingestionDeduplication-test (a type outside the deduplication allowlist)
// 3 created and deleted by filterGroup-test (nil / not_nil operators on numbers)
// Includes 6 created and deleted by the has-covered cleanup tests of securityCoverage-utils-test
// 1 created and deleted by draftWorkspace-copy-race-test
// 3 created and deleted by draftWorkspace-marking-replace-test (live objects; the 2 created in the draft emit no live event)
// +2 by change-type-test (opencti#3571)
// +1 by change-type-preview-test (opencti#3571)
// +1 by cross-type-merge-test (opencti#3571)
// +1 by absorbed-entities-test (opencti#3571)
testCreatedCounter.vulnerability = 30;
// Counts for:
// - 2 created and deleted by enrichment-liveness-test
// - 10 created and deleted by the has-covered cleanup tests of securityCoverage-utils-test
// - 2 created and deleted by securityCoverage-results-filters-test and vocabulary-coverage-usages-test, with 3 results (2 + 1)
// - 2 created and deleted by securityCoverage-domain-test (covered entities scoped to one result)
// - 1 created and deleted by securityCoverage-domain-test (results restricted by marking)
testCreatedCounter['security-coverage'] = 42;
// Includes 10 created and deleted by the has-covered cleanup tests of securityCoverage-utils-test
// - 3 created and deleted by securityCoverage-domain-test (covered entities scoped to one result)
// - 3 created and deleted by securityCoverage-domain-test (results restricted by marking)
testCreatedCounter['security-coverage-result'] = 41;

export const testUpdatedCounter: Record<string, number> = {};
// Counts for:
// - 2 by configPreset-import-markings-test (a built-in marking changed then imported back)
testUpdatedCounter['marking-definition'] = 5;
testUpdatedCounter.relationship = 9;
testUpdatedCounter.campaign = 7;
// 5 by user-test: an organization administrator added then removed by the deletion of the user (2),
// two administrators added then removed concurrently (3)
// 2 by audit-test: an organization administrator added then removed
// 1 author updated by the investigation status tests of investigation-enrichment-test
testUpdatedCounter.identity = 41;
// 1 by ingestionDeduplication-domain-test (an edit in the platform), 1 by upsert-limit-dates-test (real dates upserted)
// +1 by change-type-test (opencti#3571)
// +2 by absorbed-entities-test (opencti#3571)
// +1 by label-merge-test (a label added while a merge runs)
testUpdatedCounter.malware = 32; // and 1 org sharing by the request access workflow tests, 3 by manipulate-knowledge-component-test (creator)
testUpdatedCounter.file = 27;
testUpdatedCounter['intrusion-set'] = 23; // includes 5 by the investigation status tests of investigation-enrichment-test
testUpdatedCounter['data-component'] = 7;
// Includes 3 by publicDashboard-test (an import file pushed then deleted, an external reference added)
// and 4 by country-alias-duplicate-test (1 name and aliases update, 3 upserts renaming the Country)
testUpdatedCounter.location = 21;
// 3 by ingestionDeduplication-test (a change at the source, an edit in the platform, the source content applied again)
// +4 by middleware-test (renames keeping aliases)
// Includes 1 by the has-covered cleanup tests of securityCoverage-utils-test (created-by added)
testUpdatedCounter['attack-pattern'] = 11;
// 5 by workflow-closing-reason-test merge (1) and external status write (4) cases
testUpdatedCounter['case-incident'] = 28;
testUpdatedCounter.feedback = 1;
// Includes 3 by the has-covered cleanup tests of securityCoverage-utils-test (objects removed)
// Includes 3 by workflow-reset-authorized-members-test (access restricted, status written, access reset by the transition)
// Includes 2 by audit-test (audits breakdown), 1 status written by a transition in workflow-entity-write-test,
// and 1 original creation date by log-test (not published: it is part of the report id)
testUpdatedCounter.report = 39;
testUpdatedCounter['course-of-action'] = 3;
testUpdatedCounter['data-source'] = 1;
testUpdatedCounter['external-reference'] = 1;
testUpdatedCounter.grouping = 3;
testUpdatedCounter.incident = 5; // 1 by upsert-limit-dates-test (severity upserted, dates kept)
testUpdatedCounter.indicator = 35;
// Counts for:
// - 3 updated by killChainPhase-import-test
testUpdatedCounter['kill-chain-phase'] = 3;
// Counts for:
// - 1 updated by label-import-test
// - 2 updated by label-merge-test (edits allowed beside a running merge, then after it)
testUpdatedCounter.label = 4;
testUpdatedCounter['malware-analysis'] = 3;
testUpdatedCounter.note = 3;
// Observed data is imported twice by the loader test: the second import is an upsert that increments number_seen (1)
// + 2 upserts in observedData-domain-test
testUpdatedCounter['observed-data'] = 3;
testUpdatedCounter.opinion = 6;
testUpdatedCounter['email-addr'] = 1;
testUpdatedCounter.event = 1;
testUpdatedCounter.persona = 1;
testUpdatedCounter['ssh-key'] = 1;
// 43 case-rfi and 2 case-rft updated by the request access workflow tests (status transitions, decisions)
testUpdatedCounter['case-rfi'] = 48;
testUpdatedCounter['case-rft'] = 3; // includes 1 by workflow-migration-test (legacy status write)
// 1 updated by stixCyberObservable-test (network traffic deduplication)
testUpdatedCounter['ipv4-addr'] = 5;
// 3 updated by stixCyberObservable-test (2 upserts and 1 contributing field update in network traffic deduplication)
testUpdatedCounter['network-traffic'] = 3;
// +11 by absorbed-entities-test (opencti#3571)
// +2 by stop-redirect-test (opencti#3571)
testUpdatedCounter.tool = 23;
// 1 updated by stixCyberObservable-test (software purl upsert with another purl)
testUpdatedCounter.software = 1;
testUpdatedCounter.sighting = 8; // 2 upserts in relations-deduplication-test, 1 request access status scope by the status distribution tests of stixCoreObject-test
testUpdatedCounter['threat-actor'] = 19; // 1 by upsert-limit-dates-test (synchronized upsert)
// Counts for:
// - 2 updated by vocabulary-import-test (the description of an entry of the platform, edited then restored)
// - 32 updated by vocabulary-test parent entry behavior: HOST renamed and restored (2 + 2 x 7 subcategories parent_name),
//   SERVER description edited and restored (2), CONTAINER_WORKLOAD renamed and restored (2 + 2 x 6 subcategories parent_name)
testUpdatedCounter.vocabulary = 3 + 2 + 32;
testUpdatedCounter.vulnerability = 5;
testUpdatedCounter.iccid = 1;
testUpdatedCounter.imei = 1;
testUpdatedCounter.imsi = 1;
// Includes 3 by the has-covered cleanup tests of securityCoverage-utils-test (covered report updated)
testUpdatedCounter['security-coverage'] = 4;
testUpdatedCounter['security-coverage-result'] = 4;

export const testMergedCounter: Record<string, number> = {};
// +9 by change-type-test (opencti#3571)
// +1 by change-type-inferences-test (opencti#3571)
// +1 by change-type-preview-test (opencti#3571)
// +10 by cross-type-merge-test (opencti#3571)
// +9 by absorbed-entities-test (opencti#3571)
// +3 by stop-redirect-test (opencti#3571)
testMergedCounter.tool = 33;
// +2 by change-type-test (opencti#3571)
// +4 by change-type-inferences-test (opencti#3571)
// +1 by cross-type-merge-test (opencti#3571)
// +1 by absorbed-entities-test (opencti#3571)
// +1 by label-merge-test (a generic merge that is not one of labels)
testMergedCounter.malware = 9;
// +4 by change-type-test (opencti#3571)
// +1 by change-type-preview-test (opencti#3571)
// +4 by cross-type-merge-test (opencti#3571)
// +1 by absorbed-entities-test (opencti#3571)
testMergedCounter['threat-actor'] = 15;
testMergedCounter.identity = 1;
testMergedCounter.report = 3;
testMergedCounter.file = 3;
testMergedCounter.artifact = 1;
testMergedCounter['attack-pattern'] = 1;
testMergedCounter['case-incident'] = 2; // 1 by workflow-closing-reason-test merge case
// +4 by change-type-test (opencti#3571)
// +2 by change-type-inferences-test (opencti#3571)
// +2 by change-type-preview-test (opencti#3571)
// +2 by cross-type-merge-test (opencti#3571)
// +1 by absorbed-entities-test (opencti#3571)
testMergedCounter['intrusion-set'] = 12;
testMergedCounter['case-rfi'] = 1; // requestAccess-test merge of a decided RFI
testMergedCounter['kill-chain-phase'] = 1; // killChainPhase-merge-test
// label-merge-test: through the task, the generic merge (2), a resumed merge, an event left by a failed merge then the
// next one, an unfinished merge then the next one, the merge a request naming only part of a stopped one was refused,
// the one a request adding a label to it was refused, and the merge a stream replay repeats without a second event
testMergedCounter.label = 11;

export const testDeletedCounter: Record<string, number> = {};
// Includes 1 by the has-covered cleanup tests of securityCoverage-utils-test
testDeletedCounter.artifact = 4;
// 2 by ingestionDeduplication-test, +1 sub-technique deleted by attackPattern-test (x_mitre_id), +2 by killChainPhase-merge-test
// +2 by middleware-test (renames keeping aliases)
// Includes 23 by the has-covered cleanup tests of securityCoverage-utils-test
// 6 by securityCoverage-results-filters-test (5) and vocabulary-coverage-usages-test (1)
// +1 created and deleted by securityCoverage-domain-test (covered entities scoped to one result)
// +1 by change-type-test (opencti#3571)
// +2 by change-type-inferences-test (opencti#3571)
// +1 by change-type-preview-test (opencti#3571)
// +1 by cross-type-merge-test (opencti#3571)
testDeletedCounter['attack-pattern'] = 62;
// Includes 1 by the has-covered cleanup tests of securityCoverage-utils-test
// +1 by change-type-test (opencti#3571)
// +1 by change-type-inferences-test (opencti#3571)
// +1 by change-type-preview-test (opencti#3571)
// +1 by cross-type-merge-test (opencti#3571)
testDeletedCounter.campaign = 12; // 2 by upsert-limit-dates-test, 3 by the status distribution tests of stixCoreObject-test
// 2 by workflow-closing-reason-test merge and external status write cases, the merged source has no delete event
testDeletedCounter['case-incident'] = 20;
// 37 case-rfi and 1 case-rft deleted by the request access workflow tests (1 more case-rfi is merged)
testDeletedCounter['case-rfi'] = 46;
testDeletedCounter['case-rft'] = 3; // includes 1 by workflow-migration-test
testDeletedCounter.channel = 3; // 2 created and deleted by stixCoreObject-test (regardingOf on publishes)
// +1 by change-type-test (opencti#3571)
// +1 by change-type-preview-test (opencti#3571)
// +1 by cross-type-merge-test (opencti#3571)
testDeletedCounter['course-of-action'] = 5;
testDeletedCounter['data-component'] = 2;
testDeletedCounter['data-source'] = 2;
testDeletedCounter.directory = 3; // created and deleted by stixRefRelationships-test
testDeletedCounter['domain-name'] = 2; // created and deleted by stixCyberObservable-test (indicator returned on creation)
testDeletedCounter['email-addr'] = 1;
testDeletedCounter.event = 2;
testDeletedCounter['external-reference'] = 2; // includes 1 created and deleted by publicDashboard-test (reference on an import file)
testDeletedCounter.feedback = 2;
// +3 by change-type-test (opencti#3571)
testDeletedCounter.file = 10;
testDeletedCounter.grouping = 2;
// Includes 1 created and deleted by stixCoreObject-test, 1 by stixRelationship-test and 1 by publicDashboard-test (time series breakdown),
// and 2 by ingestionDeduplication-domain-test
// Includes 1 by the has-covered cleanup tests of securityCoverage-utils-test
// Includes 1 by the status distribution tests of stixCoreObject-test
// Includes 1 by dataTableView-attributes-test
// Includes 2 by the investigation status tests of investigation-enrichment-test
// +7 by change-type-inferences-test (opencti#3571)
testDeletedCounter.identity = 58;
testDeletedCounter.incident = 8; // 2 by upsert-limit-dates-test
// Includes 1 created and deleted by markingDefinition-test (OASIS TLP 2.0 RED id)
// Includes 1 created and deleted by stixCyberObservable-test (indicator returned on creation)
// Includes 1 created and deleted by rule-component-test (indicator based on an IPv4)
// +7 by change-type-inferences-test (opencti#3571)
// +1 by change-type-preview-test (opencti#3571)
testDeletedCounter.indicator = 47;
testDeletedCounter.infrastructure = 1;
// Counts for:
// - 2 created and deleted by enrichment-liveness-test
// - 1 created and deleted by stixRelationship-test (time series breakdown)
// - 2 created and deleted by upsert-limit-dates-test
// - 4 by the has-covered cleanup tests of securityCoverage-utils-test
// - 9 by the investigation status tests of investigation-enrichment-test
// +4 by change-type-test (opencti#3571)
// +2 by change-type-inferences-test (opencti#3571)
// +2 by change-type-preview-test (opencti#3571)
// +3 by cross-type-merge-test (opencti#3571)
// +1 by absorbed-entities-test (opencti#3571)
testDeletedCounter['intrusion-set'] = 80;
// 1 created and deleted by stixCyberObservable-test (network traffic deduplication)
// 1 created and deleted by rule-component-test (observable an indicator is based on)
testDeletedCounter['ipv4-addr'] = 3;
// Counts for:
// - 1 created and deleted by form-submission-test
// - 3 deleted by killChainPhase-import-test
// - 1 deleted by killChainPhase-merge-test (the merge target; the merged source has no delete event)
// - 1 created and deleted by dataTableView-attributes-test
testDeletedCounter['kill-chain-phase'] = 6;
// Counts for:
// - 3 created and deleted by investigation-enrichment-test
// - 3 deleted by label-import-test
// - 3 created and deleted by stixCoreObject-test (time series breakdown)
// - 14 deleted by the config preset import tests (apply 12, cache 1, paging 1)
// - 1 by draftWorkspace-copy-race-test
// - 21 deleted by label-merge-test (the merged labels have no delete event) and 6 by meta-ref-bulk-test
testDeletedCounter.label = 53;
testDeletedCounter.language = 1;
// Includes 1 created and deleted by publicDashboard-test (time series breakdown)
// and 3 created and deleted by country-alias-duplicate-test
// +1 by change-type-test (opencti#3571)
// +2 by change-type-inferences-test (opencti#3571)
// +2 by change-type-preview-test (opencti#3571)
// +1 by cross-type-merge-test (opencti#3571)
testDeletedCounter.location = 27;
testDeletedCounter['mac-addr'] = 1;
testDeletedCounter['media-content'] = 1; // created and deleted by stixCoreObject-test (regardingOf on publishes)
// Includes 2 created and deleted by form-submission-test, and 2 by stixRelationship-test and 1 by publicDashboard-test (time series breakdown),
// and 5 by ingestionDeduplication-domain-test, and 2 by upsert-limit-dates-test, and 1 by the investigation status tests of investigation-enrichment-test
// and 2 by dataTableView-attributes-test
// +7 by change-type-test (opencti#3571)
// Includes 1 created and deleted by manipulate-knowledge-component-test (creator)
// +6 by change-type-inferences-test (opencti#3571)
// +5 by change-type-preview-test (opencti#3571)
// +6 by cross-type-merge-test (opencti#3571)
// +2 by absorbed-entities-test (opencti#3571)
// +21 by label-merge-test (the merged one has no delete event) and +8 by meta-ref-bulk-test
testDeletedCounter.malware = 113; // and 2 by the request access workflow tests, 2 by the status distribution tests of stixCoreObject-test
testDeletedCounter['malware-analysis'] = 2;
testDeletedCounter['marking-definition'] = 18;
testDeletedCounter.narrative = 1;
// 1 created and deleted by stixCyberObservable-test (network traffic deduplication)
testDeletedCounter['network-traffic'] = 2;
// +10 by change-type-test (opencti#3571)
// +1 by change-type-inferences-test (opencti#3571)
// +3 by change-type-preview-test (opencti#3571)
// +7 by cross-type-merge-test (opencti#3571)
// +1 by absorbed-entities-test (opencti#3571)
testDeletedCounter.note = 28;
testDeletedCounter['observed-data'] = 2; // created and deleted by observedData-domain-test
testDeletedCounter.opinion = 4;
testDeletedCounter.persona = 1;
testDeletedCounter['phone-number'] = 2;
// Includes 13 by the has-covered cleanup tests of securityCoverage-utils-test (8 has-covered cleaned up, 5 uses or targets removed)
// +2 by change-type-inferences-test (opencti#3571)
// +1 by cross-type-merge-test (opencti#3571)
testDeletedCounter.relationship = 26; // includes 5 created and deleted by stixRelationship-test (time series breakdown)
// Includes 11 created and deleted by stixCoreObject-test and 5 by publicDashboard-test (time series breakdown), and 1 by audit-test (audits breakdown)
// Plus 3 created and deleted by workflow-entity-write-test
// Includes 5 by the has-covered cleanup tests of securityCoverage-utils-test
// 2 by securityCoverage-results-filters-test and vocabulary-coverage-usages-test
// Plus 1 created and deleted by securityCoverage-domain-test (second covered entity, covered entities scoped to one result)
// Plus 1 created and deleted by workflow-reset-authorized-members-test
// +10 by change-type-test (opencti#3571)
// +7 by change-type-preview-test (opencti#3571)
// +8 by cross-type-merge-test (opencti#3571)
testDeletedCounter.report = 108;
testDeletedCounter.sighting = 7; // 3 created and deleted by relations-deduplication-test, 2 by the status distribution tests of stixCoreObject-test
testDeletedCounter['ssh-key'] = 1;
testDeletedCounter.task = 1;
// +5 by change-type-test (opencti#3571)
// +1 by change-type-inferences-test (opencti#3571)
// +2 by change-type-preview-test (opencti#3571)
// +5 by cross-type-merge-test (opencti#3571)
testDeletedCounter['threat-actor'] = 36; // 3 by upsert-limit-dates-test
// +9 by change-type-test (opencti#3571)
// +1 by change-type-inferences-test (opencti#3571)
// +2 by change-type-preview-test (opencti#3571)
// +12 by cross-type-merge-test (opencti#3571)
// +9 by absorbed-entities-test (opencti#3571)
// +2 by stop-redirect-test (opencti#3571)
testDeletedCounter.tool = 40;
// Counts for:
// - 3 deleted by vocabulary-import-test
// - 2 created and deleted by stixCoreObject-test (time series breakdown of a vocabulary value with an uppercase indexed form)
testDeletedCounter.vocabulary = 5;
// 1 by ingestionDeduplication-test
// 3 by filterGroup-test (nil / not_nil operators on numbers)
// Includes 6 by the has-covered cleanup tests of securityCoverage-utils-test
// 1 by draftWorkspace-copy-race-test
// 3 by draftWorkspace-marking-replace-test
// +2 by change-type-test (opencti#3571)
// +1 by change-type-preview-test (opencti#3571)
// +1 by cross-type-merge-test (opencti#3571)
// +1 by absorbed-entities-test (opencti#3571)
testDeletedCounter.vulnerability = 24;
// 1 created and deleted by stixCyberObservable-test (software purl)
testDeletedCounter.software = 2;
testDeletedCounter.iccid = 4;
testDeletedCounter.imei = 3;
testDeletedCounter.imsi = 1;
// Counts for:
// - 2 created and deleted by enrichment-liveness-test
// - 10 by the has-covered cleanup tests of securityCoverage-utils-test
// - 2 by securityCoverage-results-filters-test and vocabulary-coverage-usages-test, with 3 results (2 + 1)
// - 2 created and deleted by securityCoverage-domain-test (covered entities scoped to one result)
// - 1 created and deleted by securityCoverage-domain-test (results restricted by marking)
testDeletedCounter['security-coverage'] = 40;
// Includes 10 by the has-covered cleanup tests of securityCoverage-utils-test
// - 3 created and deleted by securityCoverage-domain-test (covered entities scoped to one result)
// - 3 created and deleted by securityCoverage-domain-test (results restricted by marking)
testDeletedCounter['security-coverage-result'] = 39;

export const doTotal = (eventCounter: Record<string, number>) => {
  const allRecordKeys = Object.keys(eventCounter);
  let total = 0;
  for (let i = 0; i < allRecordKeys.length; i += 1) {
    total += eventCounter[allRecordKeys[i]];
  }
  return total;
};

export const RAW_EVENTS_SIZE = doTotal(testCreatedCounter) + doTotal(testMergedCounter) + doTotal(testDeletedCounter) + doTotal(testUpdatedCounter);

// Fixed standard ids of the built-in fintel templates, identical on every platform so that a configuration bundle
// can reference them. Frozen values of idGenFromData(ENTITY_TYPE_FINTEL_TEMPLATE, { name, settings_type }): never change them.
// Other templates keep a random standard id (fintelTemplate.ts identifier).
export const BUILT_IN_FINTEL_TEMPLATES = [
  { name: 'Executive Summary', settingsType: 'Report', standardId: 'finteltemplate--dd0a457d-6ee3-5545-8471-9a4f6f5a379f' },
  { name: 'Executive Summary', settingsType: 'Grouping', standardId: 'finteltemplate--b30e1fe4-0288-55bc-a26f-ad34fcdd295e' },
  { name: 'Incident Response Report', settingsType: 'Case-Incident', standardId: 'finteltemplate--7eeee7e5-aef1-52fa-b0c9-5c048c31f7f2' },
  { name: 'Executive Summary', settingsType: 'Case-Incident', standardId: 'finteltemplate--9b6ad121-2efd-5823-b3ec-b830322139e2' },
  { name: 'Executive Summary', settingsType: 'Case-Rfi', standardId: 'finteltemplate--1cc0bde0-6e7c-5d14-8de6-fdb3ac7410c0' },
  { name: 'Executive Summary', settingsType: 'Case-Rft', standardId: 'finteltemplate--df79a77d-21a2-536e-ab47-f23241b2f06f' },
];

export const builtInFintelTemplateStandardId = (name: string, settingsType: string) => {
  return BUILT_IN_FINTEL_TEMPLATES.find((template) => template.name === name && template.settingsType === settingsType)?.standardId;
};

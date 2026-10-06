import type { VocabularyCategory, VocabularyDefinition } from '../../generated/graphql';
import { vocabularyDefinitions } from './vocabulary-types';
import { UnsupportedError } from '../../config/errors';
import { elRawUpdateByQuery } from '../../database/engine';
import { READ_ENTITIES_INDICES } from '../../database/utils';
import { STIX_PATTERN_TYPE } from '../../utils/syntax';
import { normalizeName } from '../../schema/identifier';

// The aliases the platform keeps for an entry: it drops an alias that is the name of the entry (whatever its case), the empty ones and the
// duplicates. An entry created with the alias 'low' under the name 'low' is stored without aliases.
export const cleanVocabularyAliases = (name: string, aliases: string[] | null = []) => {
  const kept = (aliases ?? []).map((alias) => alias.trim()).filter((alias) => alias !== '' && normalizeName(alias) !== normalizeName(name));
  return kept.filter((alias, index) => kept.findIndex((other) => normalizeName(other) === normalizeName(alias)) === index);
};

export const builtInOv = [
  'pattern_type_ov',
];

// color: optional display colour (hex) of the entry, seeded where the scale carries a meaning and editable in Settings > Taxonomies > Vocabularies.
// The seeded colours are mid-tone so the tag (text in the colour on a tint of it) stays readable on the dark and the light theme.
// parent_name: the name of the entry of the parent category this entry belongs to (see VocabularyDefinition.parent).
interface OpenVocabularyEntry { key: string; description?: string; aliases?: string[]; order?: number; color?: string; parent_name?: string }
export const openVocabularies: Record<VocabularyCategory, Array<OpenVocabularyEntry>> = {
  // A
  account_type_ov: [
    { key: 'facebook', description: 'Specifies a Facebook account' },
    { key: 'ldap', description: 'Specifies an LDAP account' },
    { key: 'nis', description: 'Specifies a NIS account' },
    { key: 'openid', description: 'Specifies an OpenID account' },
    { key: 'radius', description: 'Specifies a RADIUS account' },
    { key: 'skype', description: 'Specifies a Skype account' },
    { key: 'tacacs', description: 'Specifies a TACACS account' },
    { key: 'twitter', description: 'Specifies a Twitter account' },
    { key: 'unix', description: 'Specifies a POSIX account' },
    { key: 'windows-local', description: 'Specifies a Windows local account' },
    { key: 'windows-domain', description: 'Specifies a Windows domain account' },
  ],
  // Asset vocabularies of System: the values are the OpenAEV asset enums (AssetCategory, AssetSubCategory, AssetCriticality, endpoint platforms)
  system_category_ov: [
    { key: 'HOST', description: 'Physical or virtual machine, server or workstation.', order: 1, color: '#1e88e5' },
    { key: 'CONTAINER_WORKLOAD', description: 'Container, image, Kubernetes object or serverless function.', order: 2, color: '#00897b' },
    { key: 'CLOUD_RESOURCE', description: 'Compute, storage, database, network or serverless cloud resource.', order: 3, color: '#039be5' },
    { key: 'WEB_APPLICATION', description: 'Website, web API or web service reachable over HTTP(S).', order: 4, color: '#5e35b1' },
    { key: 'NETWORK_DEVICE', description: 'Router, switch, firewall, load balancer or other network gear.', order: 5, color: '#f4511e' },
    { key: 'MOBILE_DEVICE', description: 'Smartphone or tablet (iOS / Android).', order: 6, color: '#3949ab' },
    { key: 'IOT_OT_DEVICE', description: 'IoT sensor, camera, PLC, SCADA or other operational technology.', order: 7, color: '#8d6e63' },
    { key: 'IDENTITY', description: 'User, service account, group or role.', order: 8, color: '#d81b60' },
    { key: 'SAAS_APPLICATION', description: 'Software-as-a-Service application or tenant.', order: 9, color: '#00acc1' },
    { key: 'AI_TARGET', description: 'LLM endpoint, AI agent, MCP server or RAG pipeline.', order: 10, color: '#8e24aa' },
    { key: 'SECURITY_PLATFORM', description: 'Defensive security platform: EDR, XDR, SIEM, SOAR, NDR or similar.', order: 11, color: '#43a047' },
    { key: 'GENERIC_ASSET', description: 'Anything that does not fit another category yet.', order: 12, color: '#78909c' },
    { key: 'SOURCE_CODE', description: 'Code repository, pipeline or package your teams build and ship.', order: 13, color: '#827717' },
  ],
  // Criticality on the severity scale: very high critical, high, medium, low, unknown neutral
  system_criticality_ov: [
    { key: 'VERY_HIGH', description: 'Very high business criticality', order: 1, color: '#e53935' },
    { key: 'HIGH', description: 'High business criticality', order: 2, color: '#fb8c00' },
    { key: 'MEDIUM', description: 'Medium business criticality', order: 3, color: '#f9a825' },
    { key: 'LOW', description: 'Low business criticality', order: 4, color: '#43a047' },
    { key: 'UNKNOWN', description: 'Business criticality not assessed', order: 5, color: '#78909c' },
  ],
  system_environment_ov: [
    { key: 'production', description: 'Live environment serving real users and data', order: 1, color: '#e53935' },
    { key: 'staging', description: 'Pre-production copy of production, used to validate releases', order: 2, color: '#f9a825' },
    { key: 'development', description: 'Environment where the system is built and changed', order: 3, color: '#1e88e5' },
    { key: 'test', description: 'Environment dedicated to testing, with test data', order: 4, color: '#8e24aa' },
    { key: 'other', description: 'Any other environment (lab, training, disaster recovery)', order: 5, color: '#78909c' },
  ],
  // Exposure: reachable from the internet is the warning, not reachable the safe state
  system_internet_facing_ov: [
    { key: 'yes', description: 'Reachable from the internet', order: 1, color: '#fb8c00' },
    { key: 'no', description: 'Not reachable from the internet', order: 2, color: '#43a047' },
    { key: 'unknown', description: 'Exposure not assessed', order: 3, color: '#78909c' },
  ],
  system_platform_ov: [
    { key: 'Linux', description: 'Linux operating system' },
    { key: 'Windows', description: 'Microsoft Windows operating system' },
    { key: 'MacOS', description: 'Apple macOS operating system' },
    { key: 'iOS', description: 'Apple iOS or iPadOS mobile operating system' },
    { key: 'Android', description: 'Android mobile operating system' },
    { key: 'Container', description: 'Container runtime, no host operating system of its own' },
    { key: 'Service', description: 'Agentless service endpoint, reached over the network only' },
    { key: 'Generic', description: 'Platform not tied to one operating system' },
    { key: 'Internal', description: 'Internal platform of the security tooling itself' },
    { key: 'Unknown', description: 'Platform not identified' },
  ],
  // Each subcategory names its system_category_ov entry in parent_name: the System form narrows the subcategories to the chosen category with it
  system_subcategory_ov: [
    { key: 'SERVER', description: 'Physical or virtual server running services', parent_name: 'HOST' },
    { key: 'WORKSTATION', description: 'Desktop computer used by a person', parent_name: 'HOST' },
    { key: 'LAPTOP', description: 'Portable computer used by a person', parent_name: 'HOST' },
    { key: 'VIRTUAL_MACHINE', description: 'Guest machine running on a hypervisor', parent_name: 'HOST' },
    { key: 'HYPERVISOR', description: 'Host that runs virtual machines', parent_name: 'HOST' },
    { key: 'MAINFRAME', description: 'Large central computer for critical batch and transaction work', parent_name: 'HOST' },
    { key: 'THIN_CLIENT', description: 'Light terminal that runs its sessions on a remote server', parent_name: 'HOST' },
    { key: 'CONTAINER', description: 'Running container instance', parent_name: 'CONTAINER_WORKLOAD' },
    { key: 'CONTAINER_IMAGE', description: 'Container image stored in a registry', parent_name: 'CONTAINER_WORKLOAD' },
    { key: 'KUBERNETES_POD', description: 'Kubernetes pod, one or more containers scheduled together', parent_name: 'CONTAINER_WORKLOAD' },
    { key: 'KUBERNETES_CLUSTER', description: 'Kubernetes cluster as a whole', parent_name: 'CONTAINER_WORKLOAD' },
    { key: 'KUBERNETES_NODE', description: 'Machine that runs pods in a Kubernetes cluster', parent_name: 'CONTAINER_WORKLOAD' },
    { key: 'SERVERLESS_FUNCTION', description: 'Function run on demand without a managed server', parent_name: 'CONTAINER_WORKLOAD' },
    { key: 'COMPUTE', description: 'Cloud compute instance or scale set', parent_name: 'CLOUD_RESOURCE' },
    { key: 'STORAGE', description: 'Cloud object, block or file storage', parent_name: 'CLOUD_RESOURCE' },
    { key: 'DATABASE', description: 'Managed cloud database', parent_name: 'CLOUD_RESOURCE' },
    { key: 'NETWORKING', description: 'Cloud network resource: VPC, subnet, gateway or security group', parent_name: 'CLOUD_RESOURCE' },
    { key: 'SERVERLESS', description: 'Cloud serverless service or function app', parent_name: 'CLOUD_RESOURCE' },
    { key: 'CONTAINER_REGISTRY', description: 'Cloud registry that stores container images', parent_name: 'CLOUD_RESOURCE' },
    { key: 'KUBERNETES', description: 'Managed cloud Kubernetes service', parent_name: 'CLOUD_RESOURCE' },
    { key: 'IAM_PRINCIPAL', description: 'Cloud identity: user, role or service principal', parent_name: 'CLOUD_RESOURCE' },
    { key: 'SECRETS_KEY_MGMT', description: 'Cloud vault for secrets, keys or certificates', parent_name: 'CLOUD_RESOURCE' },
    { key: 'MESSAGING_QUEUE', description: 'Cloud queue, topic or event bus', parent_name: 'CLOUD_RESOURCE' },
    { key: 'ANALYTICS_DATA', description: 'Cloud data warehouse, data lake or analytics service', parent_name: 'CLOUD_RESOURCE' },
    { key: 'AI_ML_SERVICE', description: 'Cloud AI or machine learning service', parent_name: 'CLOUD_RESOURCE' },
    { key: 'IAC_TEMPLATE', description: 'Infrastructure as code template or stack', parent_name: 'CLOUD_RESOURCE' },
    { key: 'CLOUD_OTHER', description: 'Any other cloud resource', parent_name: 'CLOUD_RESOURCE' },
    { key: 'WEBSITE', description: 'Website served to browsers', parent_name: 'WEB_APPLICATION' },
    { key: 'WEB_API', description: 'HTTP API, REST or similar', parent_name: 'WEB_APPLICATION' },
    { key: 'SINGLE_PAGE_APP', description: 'Browser application rendered on the client side', parent_name: 'WEB_APPLICATION' },
    { key: 'GRAPHQL_API', description: 'GraphQL API endpoint', parent_name: 'WEB_APPLICATION' },
    { key: 'WEB_SERVICE', description: 'Web service, SOAP or similar', parent_name: 'WEB_APPLICATION' },
    { key: 'MICROSERVICE', description: 'Small service that exposes one capability over HTTP', parent_name: 'WEB_APPLICATION' },
    { key: 'ROUTER', description: 'Device that routes traffic between networks', parent_name: 'NETWORK_DEVICE' },
    { key: 'SWITCH', description: 'Device that connects hosts on a local network', parent_name: 'NETWORK_DEVICE' },
    { key: 'FIREWALL', description: 'Device that filters network traffic', parent_name: 'NETWORK_DEVICE' },
    { key: 'LOAD_BALANCER', description: 'Device that spreads traffic across servers', parent_name: 'NETWORK_DEVICE' },
    { key: 'VPN_GATEWAY', description: 'Gateway that terminates VPN connections', parent_name: 'NETWORK_DEVICE' },
    { key: 'WIRELESS_AP', description: 'Wireless access point', parent_name: 'NETWORK_DEVICE' },
    { key: 'PROXY', description: 'Forward or reverse proxy', parent_name: 'NETWORK_DEVICE' },
    { key: 'DNS_SERVER', description: 'Server that resolves domain names', parent_name: 'NETWORK_DEVICE' },
    { key: 'DHCP_SERVER', description: 'Server that hands out network addresses', parent_name: 'NETWORK_DEVICE' },
    { key: 'SAN_NAS', description: 'Network storage array or NAS', parent_name: 'NETWORK_DEVICE' },
    { key: 'NETWORK_OTHER', description: 'Any other network device', parent_name: 'NETWORK_DEVICE' },
    { key: 'SMARTPHONE', description: 'Mobile phone', parent_name: 'MOBILE_DEVICE' },
    { key: 'TABLET', description: 'Tablet computer', parent_name: 'MOBILE_DEVICE' },
    { key: 'IOT_SENSOR', description: 'Connected sensor that reports measurements', parent_name: 'IOT_OT_DEVICE' },
    { key: 'IP_CAMERA', description: 'Network-connected video camera', parent_name: 'IOT_OT_DEVICE' },
    { key: 'GATEWAY', description: 'Gateway that links IoT or OT devices to the network', parent_name: 'IOT_OT_DEVICE' },
    { key: 'POINT_OF_SALE', description: 'Payment terminal or cash register', parent_name: 'IOT_OT_DEVICE' },
    { key: 'MEDIA_DEVICE', description: 'Connected TV, display or conference device', parent_name: 'IOT_OT_DEVICE' },
    { key: 'PLC', description: 'Programmable logic controller driving an industrial process', parent_name: 'IOT_OT_DEVICE' },
    { key: 'RTU', description: 'Remote terminal unit collecting field data', parent_name: 'IOT_OT_DEVICE' },
    { key: 'HMI', description: 'Human machine interface of an industrial process', parent_name: 'IOT_OT_DEVICE' },
    { key: 'SCADA_HISTORIAN', description: 'SCADA server or historian storing process data', parent_name: 'IOT_OT_DEVICE' },
    { key: 'MEDICAL_DEVICE', description: 'Connected medical equipment', parent_name: 'IOT_OT_DEVICE' },
    { key: 'PRINTER_PERIPHERAL', description: 'Printer, scanner or other network peripheral', parent_name: 'IOT_OT_DEVICE' },
    { key: 'BUILDING_MGMT', description: 'Building management system: access control, HVAC or lighting', parent_name: 'IOT_OT_DEVICE' },
    { key: 'USER_ACCOUNT', description: 'Account of a person', parent_name: 'IDENTITY' },
    { key: 'SERVICE_ACCOUNT', description: 'Account used by an application or a script', parent_name: 'IDENTITY' },
    { key: 'GROUP', description: 'Group of accounts sharing permissions', parent_name: 'IDENTITY' },
    { key: 'ROLE', description: 'Set of permissions assigned to accounts', parent_name: 'IDENTITY' },
    { key: 'SHARED_MAILBOX', description: 'Mailbox used by several people', parent_name: 'IDENTITY' },
    { key: 'NON_HUMAN_IDENTITY', description: 'Machine identity: API key, token, certificate or workload identity', parent_name: 'IDENTITY' },
    { key: 'SAAS_APP', description: 'Software-as-a-Service application', parent_name: 'SAAS_APPLICATION' },
    { key: 'SAAS_TENANT', description: 'Tenant of a SaaS application owned by the organization', parent_name: 'SAAS_APPLICATION' },
    { key: 'LLM_MODEL', description: 'Large language model endpoint', parent_name: 'AI_TARGET' },
    { key: 'AI_AGENT', description: 'AI agent that acts with tools', parent_name: 'AI_TARGET' },
    { key: 'MCP_SERVER', description: 'Model Context Protocol server exposing tools to AI agents', parent_name: 'AI_TARGET' },
    { key: 'RAG_PIPELINE', description: 'Retrieval augmented generation pipeline', parent_name: 'AI_TARGET' },
    { key: 'EDR', description: 'Endpoint detection and response', parent_name: 'SECURITY_PLATFORM' },
    { key: 'XDR', description: 'Extended detection and response', parent_name: 'SECURITY_PLATFORM' },
    { key: 'SIEM', description: 'Security information and event management', parent_name: 'SECURITY_PLATFORM' },
    { key: 'SOAR', description: 'Security orchestration, automation and response', parent_name: 'SECURITY_PLATFORM' },
    { key: 'NDR', description: 'Network detection and response', parent_name: 'SECURITY_PLATFORM' },
    { key: 'ISPM', description: 'Identity security posture management', parent_name: 'SECURITY_PLATFORM' },
    { key: 'EMAIL_SECURITY', description: 'Email security gateway or filter', parent_name: 'SECURITY_PLATFORM' },
    { key: 'LLM_FIREWALL', description: 'Firewall that filters prompts and answers of language models', parent_name: 'SECURITY_PLATFORM' },
    { key: 'AI_GATEWAY', description: 'Gateway that controls access to AI models', parent_name: 'SECURITY_PLATFORM' },
    { key: 'VULNERABILITY_SCANNER', description: 'Scanner that finds vulnerabilities', parent_name: 'SECURITY_PLATFORM' },
    { key: 'CODE_REPOSITORY', description: 'Source code repository: GitHub, GitLab, Bitbucket or similar', parent_name: 'SOURCE_CODE' },
    { key: 'CI_CD_PIPELINE', description: 'Pipeline that builds, tests and ships the code', parent_name: 'SOURCE_CODE' },
    { key: 'PACKAGE_REGISTRY', description: 'Registry that stores and serves the packages the teams publish', parent_name: 'SOURCE_CODE' },
    { key: 'SOFTWARE_PACKAGE', description: 'Library or package the teams build, publish or depend on', parent_name: 'SOURCE_CODE' },
    { key: 'CODE_OTHER', description: 'Any other code asset', parent_name: 'SOURCE_CODE' },
  ],
  attack_resource_level_ov: [
    {
      key: 'individual',
      description:
        'Resources limited to the average individual; Threat Actor acts independently.',
    },
    {
      key: 'club',
      description:
        'Members interact on a social and volunteer basis, often with little personal interest in the specific target. An example might be a core group of unrelated activists who regularly exchange tips on a particular blog. Group persists long term.',
    },
    {
      key: 'contest',
      description:
        'A short-lived and perhaps anonymous interaction that concludes when the participants have achieved a single goal. For example, people who break into systems just for thrills or prestige may hold a contest to see who can break into a specific target first. It also includes announced "operations" to achieve a specific goal, such as the original "OpIsrael" call for volunteers to disrupt all of Israel\'s Internet functions for a day.',
    },
    {
      key: 'team',
      description:
        'A formally organized group with a leader, typically motivated by a specific goal and organized around that goal. Group persists long term and typically operates within a single geography.',
    },
    {
      key: 'organization',
      description:
        'Larger and better resourced than a team; typically, a company or crime syndicate. Usually operates in multiple geographic areas and persists long term.',
    },
    {
      key: 'government',
      description:
        'Controls public assets and functions within a jurisdiction; very well resourced and persists long term.',
    },
  ],
  attack_motivation_ov: [
    {
      key: 'accidental',
      description:
        'A non-hostile actor whose benevolent or harmless intent inadvertently causes harm. For example, a well-meaning and dedicated employee who through distraction or poor training unintentionally causes harm to his or her organization.',
    },
    {
      key: 'coercion',
      description:
        'Being forced to act on someone else\'s behalf. Adversaries who are motivated by coercion are often forced through intimidation or blackmail to act illegally for someone else’s benefit. Unlike the other motivations, a coerced person does not act for personal gain, but out of fear of incurring a loss.',
    },
    {
      key: 'dominance',
      description:
        'A desire to assert superiority over someone or something else. Adversaries who are seeking dominance over a target are focused on using their power to force their target into submission or irrelevance. Dominance may be found with ideology in some state-sponsored attacks and with notoriety in some cyber vandalism-based attacks.',
    },
    {
      key: 'ideology',
      description:
        'A passion to express a set of ideas, beliefs, and values that may shape and drive harmful and illegal acts. Adversaries who act for ideological reasons (e.g., political, religious, human rights, environmental, desire to cause chaos/anarchy, etc.) are not usually motivated primarily by the desire for profit; they are acting on their own sense of morality, justice, or political loyalty. For example, an activist group may sabotage a company’s equipment because they believe the company is harming the environment.',
    },
    {
      key: 'notoriety',
      description:
        'Seeking prestige or to become well known through some activity. Adversaries motivated by notoriety are often seeking either personal validation or respect within a community and staying covert is not a priority. In fact, one of the main goals is to garner the respect of their target audience.',
    },
    {
      key: 'organizational-gain',
      description:
        'Seeking advantage over a competing organization, including a military organization. Adversaries motivated by increased profit or other gains through an unfairly obtained competitive advantage are often seeking theft of intellectual property, business processes, or supply chain agreements and thus accelerating their position in a market or capability.',
    },
    {
      key: 'personal-gain',
      description:
        'The desire to improve one’s own financial status. Adversaries motivated by a selfish desire for personal gain are often out for gains that come from financial fraud, hacking for hire, or intellectual property theft. While a Threat Actor or Intrusion Set may be seeking personal gain, this does not mean they are acting alone. Individuals can band together solely to maximize their own personal profits.',
    },
    {
      key: 'personal-satisfaction',
      description:
        'A desire to satisfy a strictly personal goal, including curiosity, thrill-seeking, amusement, etc. Threat Actors or Intrusion Set driven by personal satisfaction may incidentally receive some other gain from their actions, such as a profit, but their primary motivation is to gratify a personal, emotional need. Individuals can band together with others toward a mutual, but not necessarily organizational, objective.',
    },
    {
      key: 'revenge',
      description:
        'A desire to avenge perceived wrongs through harmful actions such as sabotage, violence, theft, fraud, or embarrassing certain individuals or the organization. A disgruntled Threat Actor or Intrusion Set seeking revenge can include current or former employees, who may have extensive knowledge to leverage when conducting attacks. Individuals can band together with others if the individual believes that doing so will enable them to cause more harm.',
    },
    {
      key: 'unpredictable',
      description:
        'Acting without identifiable reason or purpose and creating unpredictable events. Unpredictable is not a miscellaneous or default category. Unpredictable means a truly random and likely bizarre event, which seems to have no logical purpose to the victims.',
    },
  ],
  // C
  coverage_ov: [
    { key: 'prevention', description: 'Prevention', order: 1 },
    { key: 'detection', description: 'Detection', order: 2 },
    { key: 'vulnerability', description: 'Vulnerability', order: 3 },
    { key: 'logging', description: 'Logging', order: 4 },
  ],
  case_severity_ov: [
    { key: 'low', description: 'Low impact', aliases: ['low'], order: 1 },
    { key: 'medium', description: 'Medium impact', aliases: ['medium'], order: 2 },
    { key: 'high', description: 'High impact', aliases: ['high'], order: 3 },
    { key: 'critical', description: 'Critical impact', aliases: ['critical'], order: 4 },
  ],
  case_priority_ov: [
    { key: 'P1', description: 'Critical priority', order: 1 },
    { key: 'P2', description: 'High priority', order: 2 },
    { key: 'P3', description: 'Medium priority', order: 3 },
    { key: 'P4', description: 'Low priority', order: 4 },
  ],
  channel_types_ov: [
    { key: 'Twitter' },
    { key: 'Facebook' },
  ],
  citizenship_document_type_ov: [
    {
      key: 'birth-certificate',
      description: 'A Birth Certificate shows that a person was born within a country or to citizens of that country.',
    },
    {
      key: 'certificate-of-citizenship',
      description: 'Certificate of Citizenship is issued to people who obtain citizenship through parents or other legal processes.',
    },
    {
      key: 'certificate-of-naturalization',
      description: 'Certificate of Naturalization is Given to individuals who become citizens through the naturalization process.',
    },
    {
      key: 'national-identity',
      description: 'A national Identity (ID) is an official government-issued identification document (or number) used to verify a person\'s identity within their home country.',
    },
    {
      key: 'passport',
      description: 'Although primarily a travel document, it is also strong evidence of citizenship.',
    },
  ],
  // E
  event_type_ov: [
    {
      key: 'conference',
      description: 'Conference.',
    },
    {
      key: 'financial',
      description: 'Significant financial event.',
    },
    {
      key: 'holiday',
      description: 'Holiday, festival, time of observance.',
    },
    {
      key: 'international-summit',
      description: 'Internationals summit.',
    },
    {
      key: 'local-election',
      description: 'Local election.',
    },
    {
      key: 'national-election',
      description: 'National election.',
    },
    {
      key: 'sport-competition',
      description: 'Sport competition.',
    },
  ],
  // G
  grouping_context_ov: [
    {
      key: 'suspicious-activity',
      description:
        'A set of STIX content related to a particular suspicious activity event.',
    },
    {
      key: 'malware-analysis',
      description:
        'A set of STIX content related to a particular malware instance or family.',
    },
    {
      key: 'unspecified',
      description:
        'A set of STIX content contextually related but without any precise characterization of the contextual relationship between the objects.',
    },
  ],
  // I
  implementation_language_ov: [
    {
      key: 'applescript',
      description: 'Specifies the AppleScript programming language.',
    },
    {
      key: 'bash',
      description: 'Specifies the Bash programming language.',
    },
    {
      key: 'c',
      description: 'Specifies the C programming language.',
    },
    {
      key: 'c++',
      description: 'Specifies the C++ programming language.',
    },
    {
      key: 'c#',
      description: 'Specifies the C# programming language.',
    },
    {
      key: 'go',
      description:
        'Specifies the Go (sometimes referred to as golang) programming language.',
    },
    {
      key: 'java',
      description: 'Specifies the JAVA programming language.',
    },
    {
      key: 'javascript',
      description: 'Specifies the JavaScript programming language.',
    },
    {
      key: 'lua',
      description: 'Specifies the Lua programming language.',
    },
    {
      key: 'objective-c',
      description: 'Specifies the Objective-C programming language.',
    },
    {
      key: 'perl',
      description: 'Specifies the Perl programming language.',
    },
    {
      key: 'php',
      description: 'Specifies the PHP programming language.',
    },
    {
      key: 'powershell',
      description: 'Specifies the Windows Powershell programming language.',
    },
    {
      key: 'python',
      description: 'Specifies the Python programming language.',
    },
    {
      key: 'ruby',
      description: 'Specifies the Ruby programming language.',
    },
    {
      key: 'rust',
      description: 'Specifies the Rust programming language.',
    },
    {
      key: 'scala',
      description: 'Specifies the Scala programming language.',
    },
    {
      key: 'swift',
      description: 'Specifies the Swift programming language.',
    },
    {
      key: 'typescript',
      description: 'Specifies the TypeScript programming language.',
    },
    {
      key: 'visual-basic',
      description: 'Specifies the Visual Basic programming language.',
    },
    {
      key: 'x86-32',
      description: 'Specifies the x86 32-bit Assembly programming language.',
    },
    {
      key: 'x86-64',
      description: 'Specifies the x86 64-bit Assembly programming language.',
    },
  ],
  incident_response_types_ov: [
    { key: 'ransomware', description: 'A ransomware' },
    { key: 'data-leak', description: 'A data-leak' },
  ],
  incident_type_ov: [
    {
      key: 'alert',
      description: 'An alert.',
    },
    {
      key: 'compromise',
      description: 'A compromise.',
    },
    {
      key: 'information-system-disruption',
      description: 'Disruption in the information system.',
    },
    {
      key: 'ransomware',
      description: 'A ransomware.',
    },
    {
      key: 'reputation-damage',
      description: 'Damage to reputation.',
    },
    {
      key: 'data-leak',
      description: 'A data leak.',
    },
    {
      key: 'typosquatting',
      description: 'A typosquatting.',
    },
    {
      key: 'phishing',
      description: 'A phishing attack.',
    },
    {
      key: 'cybercrime',
      description: 'Related to cybercrime.',
    },
  ],
  incident_severity_ov: [
    { key: 'low', description: 'Low impact', aliases: ['low'], order: 1 },
    { key: 'medium', description: 'Medium impact', aliases: ['medium'], order: 2 },
    { key: 'high', description: 'High impact', aliases: ['high'], order: 3 },
    { key: 'critical', description: 'Critical impact', aliases: ['critical'], order: 4 },
  ],
  indicator_type_ov: [
    {
      key: 'anomalous-activity',
      description:
        'Unexpected, or unusual activity that may not necessarily be malicious or indicate compromise. This type of activity may include reconnaissance-like behavior such as port scans or version identification, network behavior anomalies, and asset and/or user behavioral anomalies.',
    },
    {
      key: 'anonymization',
      description:
        'Suspected anonymization tools or infrastructure (proxy, TOR, VPN, etc.).',
    },
    {
      key: 'benign',
      description:
        'Audit that is not suspicious or malicious in and of itself, but when combined with other activity may indicate suspicious or malicious behavior.',
    },
    {
      key: 'compromised',
      description: 'Assets that are suspected to be compromised.',
    },
    {
      key: 'malicious-activity',
      description: 'Patterns of suspected malicious objects and/or activity.',
    },
    {
      key: 'attribution',
      description:
        'Patterns of behavior that indicate attribution to a particular Threat Actor or Campaign.',
    },
    {
      key: 'unknown',
      description:
        'There is not enough information available to determine the type of indicator.',
    },
  ],
  infrastructure_type_ov: [
    {
      key: 'amplification',
      description:
        'Specifies infrastructure used for conducting amplification attacks.',
    },
    {
      key: 'anonymization',
      description:
        'Specific infrastructure used for anonymization, such as a proxy.',
    },
    {
      key: 'botnet',
      description:
        'Specifies the membership/makeup of a botnet, in terms of the network addresses of the hosts that comprise the botnet.',
    },
    {
      key: 'command-and-control',
      description:
        'Specifies infrastructure used for command and control (C2). This is typically a domain name or IP address.',
    },
    {
      key: 'control-system',
      description:
        'Specifies equipment such as IoT, HMI, RTU, PLC or other ICS devices.',
    },
    {
      key: 'exfiltration',
      description:
        'Specifies infrastructure used as an endpoint for data exfiltration.',
    },
    {
      key: 'firewall',
      description:
        'Specifies a device that inspects network traffic and restricts it based upon defined policies.',
    },
    {
      key: 'hosting-malware',
      description: 'Specifies infrastructure used for hosting malware.',
    },
    {
      key: 'hosting-target-lists',
      description:
        'Specifies infrastructure used for hosting a list of targets for DDOS attacks, phishing, and other malicious activities. This is typically a domain name or IP address.',
    },
    {
      key: 'phishing',
      description:
        'Specifies infrastructure used for conducting phishing attacks.',
    },
    {
      key: 'reconnaissance',
      description:
        'Specifies infrastructure used for conducting reconnaissance activities.',
    },
    {
      key: 'routers-switches',
      description:
        'Specifies IT infrastructure used to connect devices to the network.',
    },
    {
      key: 'staging',
      description:
        'Specifies infrastructure used for hosting a list of targets for DDOS attacks, phishing, and other malicious activities. This is typically a domain name or IP address.',
    },
    {
      key: 'workstation',
      description:
        'Specifies an endpoint machine used for work by an organization that needs protection.',
    },
    {
      key: 'unknown',
      description: 'Specifies an infrastructure of some unknown type.',
    },
  ],
  integrity_level_ov: [
    { key: 'low', description: 'A low level of integrity.', aliases: ['low'], order: 1 },
    { key: 'medium', description: 'A medium level of integrity.', aliases: ['medium'], order: 2 },
    { key: 'high', description: 'A high level of integrity.', aliases: ['high'], order: 3 },
    { key: 'system', description: 'A system level of integrity.', aliases: ['critical'], order: 4 },
  ],
  // M
  malware_capabilities_ov: [
    {
      key: 'accesses-remote-machines',
      description:
        'Indicates that the malware instance or family is able to access one or more remote machines.',
    },
    {
      key: 'anti-debugging',
      description:
        'Indicates that the malware instance or family is able to prevent itself from being debugged and/or from being run in a debugger or is able to make debugging more difficult.',
    },
    {
      key: 'anti-disassembly',
      description:
        'Indicates that the malware instance or family is able to prevent itself from being disassembled or make disassembly more difficult.',
    },
    {
      key: 'anti-emulation',
      description:
        'Indicates that the malware instance or family is able to prevent its execution inside of an emulator or is able to make emulation more difficult.',
    },
    {
      key: 'anti-memory-forensics',
      description:
        'Indicates that the malware instance or family is able to prevent or make memory forensics more difficult.',
    },
    {
      key: 'anti-sandbox',
      description:
        'Indicates that the malware instance or family is able to prevent sandbox-based behavioral analysis or make it more difficult.',
    },
    {
      key: 'anti-vm',
      description:
        'Indicates that the malware instance or family is able to prevent virtual machine (VM) based behavioral analysis or make it more difficult.',
    },
    {
      key: 'captures-input-peripherals',
      description:
        'Indicates that the malware instance or family is able to capture data from a system\'s input peripheral devices, such as a keyboard or mouse. This includes things like keylogging.',
    },
    {
      key: 'captures-output-peripherals',
      description:
        'Indicates that the malware instance or family captures data sent to a system\'s output peripherals, such as a display. Examples include things like screen scraping.',
    },
    {
      key: 'captures-system-state-data',
      description:
        'Indicates that the malware instance or family is able to capture information about a system\'s state (e.g., data currently in its RAM).',
    },
    {
      key: 'cleans-traces-of-infection',
      description:
        'Indicates that the malware instance or family is able to clean traces of its infection (e.g., file system artifacts) from a system.',
    },
    {
      key: 'commits-fraud',
      description:
        'Indicates that the malware instance or family commits fraud, such as click fraud (for example).',
    },
    {
      key: 'communicates-with-c2',
      description:
        'Indicates that the malware instance or family is able to communicate (i.e., send or receive data) with a command and control (C2) server.',
    },
    {
      key: 'compromises-data-availability',
      description:
        'Indicates that the malware instance or family is able to compromise the availability of data on the local system on which it is executing and/or one or more remote systems. For example, encrypting data on disk, as done by ransomware.',
    },
    {
      key: 'compromises-data-integrity',
      description:
        'Indicates that the malware instance or family is able to compromise the integrity of some data that resides on (e.g., in the case of files) or is received/transmitted (e.g., in the case of network traffic) by the system on which it is executing.',
    },
    {
      key: 'compromises-system-availability',
      description:
        'Indicates that the malware instance or family is able to consume system resources for its malicious purposes, such as password cracking or participating in a DDoS botnet, thereby compromising the availability of the local system and/or one or more remote systems.',
    },
    {
      key: 'controls-local-machine',
      description:
        'Indicates that the malware instance or family is able to control the machine on which it is executing (e.g., RATs).',
    },
    {
      key: 'degrades-security-software',
      description:
        'Indicates that the malware instance or family is able to bypass or disable security programs or operating system security features on a system (including mobile devices), either by stopping them from executing or by making changes to their code or configuration parameters. For example, malware that blocks the local machine from accessing the websites of security vendors.',
    },
    {
      key: 'degrades-system-updates',
      description:
        'Indicates that the malware instance or family is able to disable the downloading and installation of system updates and patches.',
    },
    {
      key: 'determines-c2-server',
      description:
        'Indicates that the malware instance or family is able to identify one or more command and control (C2) servers with which to communicate (e.g., DGA).',
    },
    {
      key: 'emails-spam',
      description:
        'Indicates that the malware instance or family is able to send spam email messages.',
    },
    {
      key: 'escalates-privileges',
      description:
        'Indicates that the malware instance or family is able to escalate the privileges under which it is executing.',
    },
    {
      key: 'evades-av',
      description:
        'Indicates that the malware instance or family is able to evade detection by antivirus tools.',
    },
    {
      key: 'exfiltrates-data',
      description:
        'Indicates that the malware instance or family is able to gather, prepare, (possibly obfuscate) data and transmit it to exfiltration points.',
    },
    {
      key: 'fingerprints-host',
      description:
        'Indicates that the malware instance or family is able to fingerprint or probe the configuration of the host system on which it is executing for the purpose of altering its behavior based on this environment.',
    },
    {
      key: 'hides-artifacts',
      description:
        'Indicates that the malware instance or family is able to hide its artifacts, such as files and open ports.',
    },
    {
      key: 'hides-executing-code',
      description:
        'Indicates that the malware instance or family is able to hide its code by compromising the bootloader, kernel modules, hypervisor, etc.',
    },
    {
      key: 'infects-files',
      description:
        'Indicates that the malware instance or family is able to infect one or more files on the system on which it executes. For example, malware which injects a malicious payload into all PDFs on a host as a means of propagation.',
    },
    {
      key: 'infects-remote-machines',
      description:
        'Indicates that the malware instance or family is able to self-propagate to a remote machine or infect a remote machine with malware that is different than itself.',
    },
    {
      key: 'installs-other-components',
      description:
        'Indicates that the malware instance or family is able to install additional components. This encompasses the dropping/downloading of other malicious components such as libraries, other malware, and tools.',
    },
    {
      key: 'persists-after-system-reboot',
      description:
        'Indicates that the malware instance or family is able to continue executing after the reboot of the system on which it is resident.',
    },
    {
      key: 'prevents-artifact-access',
      description:
        'Indicates that the malware instance or family is able to prevent its artifacts (e.g., files, registry keys, etc.) from being accessed.',
    },
    {
      key: 'prevents-artifact-deletion',
      description:
        'Indicates that the malware instance or family is able to prevent its artifacts (e.g., files, registry keys, etc.) from being deleted.',
    },
    {
      key: 'probes-network-environment',
      description:
        'Indicates that the malware instance or family is able to probe the properties of its network environment, e.g. to determine whether it funnels traffic through a proxy.',
    },
    {
      key: 'self-modifies',
      description:
        'Indicates that the malware instance or family is able to modify itself.',
    },
    {
      key: 'steals-authentication-credentials',
      description:
        'Indicates that the malware instance is able to steal authentication credentials.',
    },
    {
      key: 'violates-system-operational-integrity',
      description:
        'Indicates that the malware instance or family is able to compromise the operational integrity of the system on which it is executing and/or one or more remote systems, e.g., by causing them to operate beyond their set of specified operational parameters. For example, malware that causes the CPU fan on the machine that it is executing to spin at a higher than normal speed.',
    },
  ],
  malware_result_ov: [
    { key: 'malicious', description: 'The tool reported the malware binary as malicious.' },
    { key: 'suspicious', description: 'The tool reported the malware binary as suspicious but not definitively malicious.' },
    { key: 'benign', description: 'The tool reported the malware binary as benign.' },
    { key: 'unknown', description: 'The tool was unable to determine whether the malware binary is malicious.' },
  ],
  malware_type_ov: [
    {
      key: 'adware',
      description:
        'Any software that is funded by advertising. Adware may also gather sensitive user information from a system.',
    },
    {
      key: 'backdoor',
      description:
        'A malicious program that allows an attacker to perform actions on a remote system, such as transferring files, acquiring passwords, or executing arbitrary commands [NIST800-83].',
    },
    {
      key: 'bot',
      description:
        'A program that resides on an infected system, communicating with and forming part of a botnet. The bot may be implanted by a worm or Trojan, which opens a backdoor. The bot then monitors the backdoor for further instructions.',
    },
    {
      key: 'bootkit',
      description:
        'A malicious program which targets the Master Boot Record of the target computer.',
    },
    {
      key: 'ddos',
      description:
        'A program that is used to perform a distributed denial of service attack.',
    },
    {
      key: 'downloader',
      description:
        'A small trojan file programmed to download and execute other files, usually more complex malware.',
    },
    {
      key: 'dropper',
      description:
        'A type of trojan that deposits an enclosed payload (generally, other malware) onto the target computer.',
    },
    {
      key: 'exploit-kit',
      description: 'A software toolkit to target common vulnerabilities.',
    },
    {
      key: 'keylogger',
      description:
        'A type of malware that surreptitiously monitors keystrokes and either records them for later retrieval or sends them back to a central collection point.',
    },
    {
      key: ' ransomware',
      description:
        'A type of malware that encrypts files on a victim\'s system, demanding payment of ransom in return for the access codes required to unlock files.',
    },
    {
      key: 'remote-access-trojan',
      description:
        'A remote access trojan program (or RAT), is a trojan horse capable of controlling a machine through commands issued by a remote attacker.',
    },
    {
      key: 'resource-exploitation',
      description:
        'A type of malware that steals a system\'s resources (e.g., CPU cycles), such as a malicious bitcoin miner.',
    },
    {
      key: 'rogue-security-software',
      description:
        'A fake security product that demands money to clean phony infections.',
    },
    {
      key: 'rootkit',
      description:
        'A type of malware that hides its files or processes from normal methods of monitoring in order to conceal its presence and activities. Rootkits can operate at a number of levels, from the application level — simply replacing or adjusting the settings of system software to prevent the display of certain information — through hooking certain functions or inserting modules or drivers into the operating system kernel, to the deeper level of firmware or virtualization rootkits, which are activated before the operating system and thus even harder to detect while the system is running.',
    },
    {
      key: 'screen-capture',
      description:
        'A type of malware used to capture images from the target systems screen, used for exfiltration and command and control.',
    },
    {
      key: 'spyware',
      description:
        'Software that gathers information on a user\'s system without their knowledge and sends it to another party. Spyware is generally used to track activities for the purpose of delivering advertising.',
    },
    {
      key: 'trojan',
      description:
        'Any malicious computer program which is used to hack into a computer by misleading users of its true intent.',
    },
    {
      key: 'unknown',
      description:
        'There is not enough information available to determine the type of malware.',
    },
    {
      key: 'virus',
      description:
        'A malicious computer program that replicates by reproducing itself or infecting other programs by modifying them.',
    },
    {
      key: 'webshell',
      description:
        'A malicious script used by an attacker with the intent to escalate and maintain persistent access on an already compromised web application.',
    },
    {
      key: 'wiper',
      description:
        'A piece of malware whose primary aim is to delete files or entire disks on a machine.',
    },
    {
      key: 'worm',
      description:
        'A self-replicating, self-contained program that usually executes itself without user intervention.',
    },
  ],
  // N
  note_types_ov: [
    { key: 'internal' },
    { key: 'assessment' },
    { key: 'analysis' },
    { key: 'feedback' },
    { key: 'external' },
  ],
  // O
  opinion_ov: [
    {
      key: 'strongly-disagree',
      description: 'The creator strongly disagrees with the information and believes it is inaccurate or incorrect.',
      order: 1,
    },
    {
      key: 'disagree',
      description: 'The creator disagrees with the information and believes it is inaccurate or incorrect.',
      order: 2,
    },
    { key: 'neutral', description: 'The creator is neutral about the accuracy or correctness of the information.', order: 3 },
    {
      key: 'agree',
      description: 'The creator agrees with the information and believes that it is accurate and correct.',
      order: 4,
    },
    {
      key: 'strongly-agree',
      description: 'The creator strongly agrees with the information and believes that it is accurate and correct.',
      order: 5,
    },
  ],
  organization_type_ov: [
    {
      key: 'constituent',
      description: 'Group, or entity that is a part of or associated with the organization, often having a stake or interest in its activities, decisions, or outcomes.',
    },
    {
      key: 'csirt',
      description: 'Computer Security Incident Response Team. Specialized team or unit responsible for responding to and managing incidents that pose a threat to the security of an organization\'s information technology systems.',
    },
    {
      key: 'partner',
      description: 'Entity, organization, or individual with whom a collaboration or a working relationship is established to address or enhance various aspects of information sharing.',
    },
    {
      key: 'vendor',
      description: 'Organizations often collaborate with cybersecurity vendors or solution providers to implement security technologies, tools, or services to protect their systems and data.',
    },
    {
      key: 'other',
      description: 'Other type of Organizations',
    },
  ],
  // P
  permissions_ov: [
    { key: 'User' },
    { key: 'Administrator' },
  ],
  platforms_ov: [
    { key: 'android' },
    { key: 'macos' },
    { key: 'linux' },
    { key: 'windows' },
  ],
  closing_reason_ov: [
    { key: 'true-positive', description: 'Confirmed and handled', order: 1 },
    { key: 'false-positive', description: 'Not a real threat', order: 2 },
    { key: 'duplicate', description: 'Duplicate of another entity', order: 3 },
    { key: 'indeterminate', description: 'Could not be confirmed or dismissed', order: 4 },
    { key: 'other', description: 'Other reason', order: 5 },
  ],
  collection_layers_ov: [
    { key: 'container' },
    { key: 'cloud-control-plane' },
    { key: 'host' },
    { key: 'OSINT' },
    { key: 'network' },
  ],
  pattern_type_ov: [
    { key: STIX_PATTERN_TYPE },
    { key: 'pcre' },
    { key: 'sigma' },
    { key: 'snort' },
    { key: 'suricata' },
    { key: 'yara' },
    { key: 'tanium-signal' },
    { key: 'spl' },
    { key: 'eql' },
    { key: 'shodan' },
    { key: 'nova' },
  ],
  processor_architecture_ov: [
    {
      key: 'alpha',
      description: 'Specifies the Alpha architecture.',
    },
    {
      key: 'arm',
      description: 'Specifies the ARM architecture.',
    },
    {
      key: 'ia-64',
      description: 'Specifies the 64-bit IA (Itanium) architecture.',
    },
    {
      key: 'mips',
      description: 'Specifies the MIPS architecture.',
    },
    {
      key: 'powerpc',
      description: 'Specifies the PowerPC architecture.',
    },
    {
      key: 'sparc',
      description: 'Specifies the SPARC architecture.',
    },
    {
      key: 'x86',
      description: 'Specifies the 32-bit x86 architecture.',
    },
    {
      key: 'x86-64',
      description: 'Specifies the 64-bit x86 architecture.',
    },
  ],
  persona_type_ov: [
    { key: 'true name' },
    { key: 'previous true name' },
    { key: 'nickname' },
    { key: 'moniker' },
    { key: 'assumed name' },
    { key: 'alternative spelling/transliteration' },
    { key: 'unknown' },
  ],
  // R
  reliability_ov: [
    {
      key: 'A - Completely reliable',
      description: 'No doubt of authenticity, trustworthiness, or competency; has a history of complete reliability',
      order: 1,
    },
    {
      key: 'B - Usually reliable',
      description: 'Minor doubt about authenticity, trustworthiness, or competency; has a history of valid information most of the time',
      order: 2,
    },
    {
      key: 'C - Fairly reliable',
      description: 'Doubt of authenticity, trustworthiness, or competency but has provided valid information in the past',
      order: 3,
    },
    {
      key: 'D - Not usually reliable',
      description: 'Significant doubt about authenticity, trustworthiness, or competency but has provided valid information in the past',
      order: 4,
    },
    {
      key: 'E - Unreliable',
      description: 'Lacking in authenticity, trustworthiness, and competency; history of invalid information',
      order: 5,
    },
    {
      key: 'F - Reliability cannot be judged',
      description: 'No basis exists for evaluating the reliability of the source',
      order: 6,
    },
  ],
  report_types_ov: [
    { key: 'threat-report' },
    { key: 'internal-report' },
  ],
  request_for_information_types_ov: [
    { key: 'none' },
  ],
  request_for_takedown_types_ov: [
    { key: 'phishing' },
    { key: 'brand-abuse' },
  ],
  // S
  security_platform_type_ov: [
    { key: 'EDR' },
    { key: 'XDR' },
    { key: 'SIEM' },
    { key: 'SOAR' },
    { key: 'NDR' },
    { key: 'ISPM' },
  ],
  service_status_ov: [
    {
      key: 'SERVICE_CONTINUE_PENDING',
      description: 'The service continue is pending.',
    },
    {
      key: 'SERVICE_PAUSE_PENDING',
      description: 'The service pause is pending.',
    },
    { key: 'SERVICE_PAUSED', description: 'The service is paused.' },
    { key: 'SERVICE_RUNNING', description: 'The service is running.' },
    { key: 'SERVICE_START_PENDING', description: 'The service is starting.' },
    { key: 'SERVICE_STOP_PENDING', description: 'The service is stopping.' },
    { key: 'SERVICE_STOPPED', description: 'The service is not running.' },
  ],
  service_type_ov: [
    {
      key: 'SERVICE_KERNEL_DRIVER',
      description: 'The service is a device driver.',
    },
    {
      key: 'SERVICE_FILE_SYSTEM_DRIVER',
      description: 'The service is a file system driver.',
    },
    {
      key: 'SERVICE_WIN32_OWN_PROCESS',
      description: 'The service runs in its own process.',
    },
    {
      key: 'SERVICE_WIN32_SHARE_PROCESS',
      description: 'The service shares a process with other services.',
    },
  ],
  start_type_ov: [
    {
      key: 'SERVICE_AUTO_START',
      description:
        'A service started automatically by the service control manager during system startup.',
    },
    {
      key: 'SERVICE_BOOT_START',
      description:
        'A device driver started by the system loader. This value is valid only for driver services.',
    },
    {
      key: 'SERVICE_DEMAND_START',
      description:
        'A service started by the service control manager when a process calls the StartService function.',
    },
    {
      key: 'SERVICE_DISABLED',
      description:
        'A service that cannot be started. Attempts to start the service result in the error code ERROR_SERVICE_DISABLED.',
    },
    {
      key: 'SERVICE_SYSTEM_ALERT',
      description:
        'A device driver started by the IoInitSystem function. This value is valid only for driver services.',
    },
  ],
  // T
  threat_actor_group_type_ov: [
    { key: 'activist' },
    { key: 'competitor' },
    { key: 'crime-syndicate' },
    { key: 'criminal' },
    { key: 'hacker' },
    { key: 'insider-accidental' },
    { key: 'insider-disgruntled' },
    { key: 'nation-state' },
    { key: 'sensationalist' },
    { key: 'spy' },
    { key: 'terrorist' },
    { key: 'unknown' },
  ],
  threat_actor_group_role_ov: [
    {
      key: 'agent',
      description:
        'Threat actor executes attacks either on behalf of themselves or at the direction of someone else.',
    },
    {
      key: 'director',
      description:
        'The threat actor who directs the activities, goals, and objectives of the malicious activities.',
    },
    {
      key: 'independent',
      description: 'A threat actor acting by themselves.',
    },
    {
      key: 'infrastructure-architect',
      description: 'Someone who designs the battle space.',
    },
    {
      key: 'infrastructure-operator',
      description:
        'The threat actor who provides and supports the attack infrastructure that is used to deliver the attack (botnet providers, cloud services, etc.).',
    },
    {
      key: 'malware-author',
      description:
        'The threat actor who authors malware or other malicious tools.',
    },
    {
      key: 'sponsor',
      description: 'The threat actor who funds the malicious activities.',
    },
  ],
  threat_actor_group_sophistication_ov: [
    {
      key: 'none',
      description:
        'Can carry out random acts of disruption or destruction by running tools they do not understand. Actors in this category have average computer skills.',
    },
    {
      key: 'minimal',
      description:
        'Can minimally use existing and frequently well known and easy-to-find techniques and programs or scripts to search for and exploit weaknesses in other computers. Commonly referred to as a script-kiddie.',
    },
    {
      key: 'intermediate',
      description:
        'Can proficiently use existing attack frameworks and toolkits to search for and exploit vulnerabilities in computers or systems. Actors in this category have computer skills equivalent to an IT professional and typically have a working knowledge of networks, operating systems, and possibly even defensive techniques and will typically exhibit some operational security.',
    },
    {
      key: 'advanced',
      description:
        'Can develop their own tools or scripts from publicly known vulnerabilities to target systems and users. Actors in this category are very adept at IT systems and have a background in software development along with a solid understanding of defensive techniques and operational security.\n\nThese actors rely on others to find and identify weaknesses and vulnerabilities in systems, but are able to create their own tools, delivery mechanisms, and execution strategies.',
    },
    {
      key: 'expert',
      description:
        'Can focus on the discovery and use of unknown malicious code, are is adept at installing user and kernel mode rootkits, frequently use data mining tools, target corporate executives and key users (government and industry) for the purpose of stealing personal and corporate data. Actors in this category are very adept at IT systems and software development and are experts with security systems, defensive techniques, attack methods, and operational security.',
    },
    {
      key: 'innovator',
      description:
        'Typically, criminal or state actors who are organized, highly technical, proficient, well-funded professionals working in teams to discover new vulnerabilities and develop exploits.\n\nDemonstrates sophisticated capability. An innovator has the ability to create and script unique programs and codes targeting virtually any form of technology. At this level, this actor has a deep knowledge of networks, operating systems, programming languages, firmware, and infrastructure topologies and will demonstrate operational security when conducting his activities. Innovators are largely responsible for the discovery of 0-day vulnerabilities and the development of new attack techniques.',
    },
    {
      key: 'strategic',
      description:
        'State actors who create vulnerabilities through an active program to "influence" commercial products and services during design, development or manufacturing, or with the ability to impact products while in the supply chain to enable exploitation of networks and systems of interest.',
    },
  ],
  threat_actor_individual_type_ov: [
    { key: 'activist' },
    { key: 'competitor' },
    { key: 'crime-syndicate' },
    { key: 'criminal' },
    { key: 'hacker' },
    { key: 'insider-accidental' },
    { key: 'insider-disgruntled' },
    { key: 'nation-state' },
    { key: 'sensationalist' },
    { key: 'spy' },
    { key: 'terrorist' },
    { key: 'unknown' },
  ],
  threat_actor_individual_role_ov: [
    {
      key: 'agent',
      description:
        'Threat actor executes attacks either on behalf of themselves or at the direction of someone else.',
    },
    {
      key: 'director',
      description:
        'The threat actor who directs the activities, goals, and objectives of the malicious activities.',
    },
    {
      key: 'independent',
      description: 'A threat actor acting by themselves.',
    },
    {
      key: 'infrastructure-architect',
      description: 'Someone who designs the battle space.',
    },
    {
      key: 'infrastructure-operator',
      description:
        'The threat actor who provides and supports the attack infrastructure that is used to deliver the attack (botnet providers, cloud services, etc.).',
    },
    {
      key: 'malware-author',
      description:
        'The threat actor who authors malware or other malicious tools.',
    },
    {
      key: 'sponsor',
      description: 'The threat actor who funds the malicious activities.',
    },
  ],
  threat_actor_individual_sophistication_ov: [
    {
      key: 'none',
      description:
        'Can carry out random acts of disruption or destruction by running tools they do not understand. Actors in this category have average computer skills.',
    },
    {
      key: 'minimal',
      description:
        'Can minimally use existing and frequently well known and easy-to-find techniques and programs or scripts to search for and exploit weaknesses in other computers. Commonly referred to as a script-kiddie.',
    },
    {
      key: 'intermediate',
      description:
        'Can proficiently use existing attack frameworks and toolkits to search for and exploit vulnerabilities in computers or systems. Actors in this category have computer skills equivalent to an IT professional and typically have a working knowledge of networks, operating systems, and possibly even defensive techniques and will typically exhibit some operational security.',
    },
    {
      key: 'advanced',
      description:
        'Can develop their own tools or scripts from publicly known vulnerabilities to target systems and users. Actors in this category are very adept at IT systems and have a background in software development along with a solid understanding of defensive techniques and operational security.\n\nThese actors rely on others to find and identify weaknesses and vulnerabilities in systems, but are able to create their own tools, delivery mechanisms, and execution strategies.',
    },
    {
      key: 'expert',
      description:
        'Can focus on the discovery and use of unknown malicious code, are is adept at installing user and kernel mode rootkits, frequently use data mining tools, target corporate executives and key users (government and industry) for the purpose of stealing personal and corporate data. Actors in this category are very adept at IT systems and software development and are experts with security systems, defensive techniques, attack methods, and operational security.',
    },
    {
      key: 'innovator',
      description:
        'Typically, criminal or state actors who are organized, highly technical, proficient, well-funded professionals working in teams to discover new vulnerabilities and develop exploits.\n\nDemonstrates sophisticated capability. An innovator has the ability to create and script unique programs and codes targeting virtually any form of technology. At this level, this actor has a deep knowledge of networks, operating systems, programming languages, firmware, and infrastructure topologies and will demonstrate operational security when conducting his activities. Innovators are largely responsible for the discovery of 0-day vulnerabilities and the development of new attack techniques.',
    },
    {
      key: 'strategic',
      description:
        'State actors who create vulnerabilities through an active program to "influence" commercial products and services during design, development or manufacturing, or with the ability to impact products while in the supply chain to enable exploitation of networks and systems of interest.',
    },
  ],
  tool_types_ov: [
    {
      key: 'denial-of-service',
      description: 'Tools used to perform denial of service attacks or DDoS attacks, such as Low Orbit Ion Cannon (LOIC) and DHCPig',
    },
    { key: 'exploitation', description: 'Tools used to exploit software and systems, such as sqlmap and Metasploit' },
    { key: 'information-gathering', description: 'Tools used to enumerate system and network information, e.g., NMAP' },
    { key: 'network-capture', description: 'Tools used to capture network traffic, such as Wireshark and Kismet' },
    {
      key: 'credential-exploitation',
      description: 'Tools used to crack password databases or otherwise exploit/discover credentials, either locally or remotely, such as John the Ripper and NCrack',
    },
    { key: 'remote-access', description: 'Tools used to access machines remotely, such as VNC and Remote Desktop' },
    {
      key: 'vulnerability-scanning',
      description: 'Tools used to scan systems and networks for vulnerabilities, e.g., Nessus',
    },
    { key: 'unknown', description: 'There is not enough information available to determine the type of tool' },
  ],
  gender_ov: [
    { key: 'male' },
    { key: 'female' },
    { key: 'nonbinary' },
    { key: 'other' },
    { key: 'unknown' },
  ],
  marital_status_ov: [
    { key: 'annulled' },
    { key: 'divorced' },
    { key: 'domestic_partner' },
    { key: 'legally_separated' },
    { key: 'separated' },
    { key: 'married' },
    { key: 'never_married' },
    { key: 'polygamous' },
    { key: 'single' },
    { key: 'widowed' },
  ],
  hair_color_ov: [
    { key: 'black' },
    { key: 'brown' },
    { key: 'blond' },
    { key: 'red' },
    { key: 'green' },
    { key: 'blue' },
    { key: 'gray' },
    { key: 'bald' },
    { key: 'other' },
  ],
  eye_color_ov: [
    { key: 'black' },
    { key: 'brown' },
    { key: 'green' },
    { key: 'blue' },
    { key: 'hazel' },
    { key: 'other' },
  ],
  key_type_ov: [
    { key: 'rsa' },
    { key: 'ecdsa' },
    { key: 'ed25519' },
    { key: 'dsa' },
  ],
};

// The input the platform seeds for a built-in vocabulary entry; the colour is only set when the entry carries one.
export const seedVocabularyInput = (category: VocabularyCategory, entry: typeof openVocabularies[VocabularyCategory][number]) => {
  const { key, description, aliases, order, color, parent_name } = entry;
  return {
    name: key,
    description: description ?? '',
    aliases: aliases ?? [],
    category,
    order,
    ...(color ? { color } : {}),
    ...(parent_name ? { parent_name } : {}),
    builtIn: builtInOv.includes(category),
  };
};

// Before parent_name, a System subcategory named its category at the end of its description: "Server (category: HOST)".
// Returns the category and the description without the suffix, or undefined when the description names no category.
const LEGACY_PARENT_SUFFIX = /\s*\(category: ([^)]+)\)\s*$/;
export const systemSubcategoryParentFromDescription = (description?: string | null) => {
  const match = description?.match(LEGACY_PARENT_SUFFIX);
  if (!description || !match) {
    return undefined;
  }
  return { parentName: match[1].trim(), description: description.replace(LEGACY_PARENT_SUFFIX, '').trim() };
};

const toVocabularyDefinition = (key: string, value: typeof vocabularyDefinitions[VocabularyCategory]): VocabularyDefinition => {
  return { key: key as VocabularyCategory, ...value, closed: value.closed ?? false };
};

export const getVocabulariesCategories = (): VocabularyDefinition[] => {
  return Object.entries(vocabularyDefinitions)
    .filter(([_, value]) => value.entity_types?.length > 0)
    .map(([key, value]) => toVocabularyDefinition(key, value))
    .sort();
};

export const getVocabularyCategory = (key: string): VocabularyDefinition | undefined => {
  const value = vocabularyDefinitions[key as VocabularyCategory];
  return value ? toVocabularyDefinition(key, value) : undefined;
};

export const isEntityFieldAnOpenVocabulary = (fieldName: string, entityType: string) => {
  return Object.entries(vocabularyDefinitions)
    .filter(([, { entity_types }]) => entity_types.includes(entityType))
    .filter(([, { fields }]) => fields.some(({ key }) => key === fieldName)).length > 0;
};

export const getVocabularyCategoryForField = (fieldName: string, entityType: string) => {
  const definitions = Object.entries(vocabularyDefinitions)
    .filter(([, { entity_types }]) => entity_types.includes(entityType))
    .filter(([, { fields }]) => fields.some(({ key }) => key === fieldName))
    .map(([cat, def]) => ({ cat, def }));
  if (definitions.length === 1) {
    const { def, cat } = definitions[0];
    const field = def.fields.find(({ key }) => key === fieldName);
    return { definition: def, category: cat, field };
  }
  throw UnsupportedError('You can\'t have multiple category on the same field for the same entity type', {
    fieldName,
    entityType,
  });
};

export const updateElasticVocabularyValue = async (oldNames: string[], name: string, category: VocabularyDefinition) => {
  await elRawUpdateByQuery({
    index: READ_ENTITIES_INDICES,
    wait_for_completion: false,
    body: {
      script: {
        source: 'for(field in params.category.fields) for(oldName in params.oldNames) if(ctx._source[field.key] instanceof List && ctx._source[field.key].indexOf(oldName) > -1){ ctx._source[field.key][ctx._source[field.key].indexOf(oldName)] = params.name; ctx._source[field.key] = ctx._source[field.key].stream().distinct().collect(Collectors.toList()) } else if (ctx._source[field.key] == oldName) ctx._source[field.key] = params.name;',
        lang: 'painless',
        params: { oldNames, name, category },
      },
      query: {
        bool: {
          must: [
            {
              bool: {
                should: [
                  ...category.fields.map((f) => ({
                    terms: {
                      [`${f.key}.keyword`]: oldNames,
                    },
                  })),
                ],
                minimum_should_match: 1,
              },
            },
            {
              bool: {
                should: [
                  ...category.fields.map((f) => ({
                    exists: {
                      field: f.key,
                    },
                  })),
                ],
                minimum_should_match: 1,
              },
            },
          ],
        },
      },
    },
  });
};

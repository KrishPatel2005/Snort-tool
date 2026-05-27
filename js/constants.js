// ==================================================
// SNORT RULE BUILDER CONSTANTS
// Fixed data and configuration values
// ==================================================

// Rule Actions
const RULE_ACTIONS = [
    { value: 'alert', label: 'Alert', description: 'Generate an alert and log the packet' },
    { value: 'log', label: 'Log', description: 'Just log the packet (no alert)' },
    { value: 'pass', label: 'Pass', description: 'Let the packet through without logging' },
    { value: 'drop', label: 'Drop', description: 'Block the packet (requires inline mode)' },
    { value: 'reject', label: 'Reject', description: 'Block and send reset to sender' }
];

// Network Protocols
const PROTOCOLS = [
    { value: 'tcp', label: 'TCP', description: 'Transmission Control Protocol (web, email, file transfers)' },
    { value: 'udp', label: 'UDP', description: 'User Datagram Protocol (DNS, streaming media)' },
    { value: 'icmp', label: 'ICMP', description: 'Internet Control Message Protocol (ping, network diagnostics)' },
    { value: 'ip', label: 'IP', description: 'Any IP traffic' }
];

// Direction Operators
const DIRECTIONS = [
    { value: '->', label: '→ (to destination)', description: 'From source to destination' },
    { value: '<>', label: '↔ (bidirectional)', description: 'Traffic in both directions' }
];

// Classification Types (for professional rule categorization)
const CLASSIFICATIONS = [
    { value: 'web-application-attack', label: 'Web Application Attack', priority: 1 },
    { value: 'attempted-recon', label: 'Attempted Reconnaissance', priority: 2 },
    { value: 'trojan-activity', label: 'Trojan Activity', priority: 1 },
    { value: 'misc-attack', label: 'Misc Attack', priority: 2 },
    { value: 'policy-violation', label: 'Policy Violation', priority: 2 },
    { value: 'misc-activity', label: 'Misc Activity', priority: 3 },
    { value: 'attempted-admin', label: 'Attempted Administrator Privilege Gain', priority: 1 },
    { value: 'attempted-dos', label: 'Attempted Denial of Service', priority: 2 },
    { value: 'attempted-user', label: 'Attempted User Privilege Gain', priority: 1 },
    { value: 'inappropriate-content', label: 'Inappropriate Content', priority: 3 },
    { value: 'network-scan', label: 'Network Scan', priority: 2 },
    { value: 'non-standard-protocol', label: 'Non-Standard Protocol', priority: 2 },
    { value: 'protocol-command-decode', label: 'Protocol Command Decode', priority: 3 },
    { value: 'string-detect', label: 'String Detection', priority: 3 },
    { value: 'suspicious-filename-detect', label: 'Suspicious Filename Detection', priority: 2 },
    { value: 'suspicious-login', label: 'Suspicious Login', priority: 2 },
    { value: 'system-call-detect', label: 'System Call Detection', priority: 2 },
    { value: 'unusual-client-port-connection', label: 'Unusual Client Port Connection', priority: 2 },
    { value: 'web-application-activity', label: 'Web Application Activity', priority: 3 }
];

// Priority Levels
const PRIORITIES = [
    { value: 1, label: '1 (High)', description: 'Critical threats - immediate attention required' },
    { value: 2, label: '2 (Medium)', description: 'Important threats - investigate soon' },
    { value: 3, label: '3 (Low)', description: 'Informational - monitor trends' }
];

// Common Network Variables
const NETWORK_VARIABLES = [
    'any',
    '$HOME_NET',
    '$EXTERNAL_NET',
    '!$HOME_NET',
    '!$EXTERNAL_NET',
    '$HTTP_SERVERS',
    '$SMTP_SERVERS',
    '$SQL_SERVERS',
    '$DNS_SERVERS'
];

// Common Port Ranges
const COMMON_PORTS = [
    { value: 'any', label: 'Any Port' },
    { value: '21', label: '21 (FTP)' },
    { value: '22', label: '22 (SSH)' },
    { value: '23', label: '23 (Telnet)' },
    { value: '25', label: '25 (SMTP)' },
    { value: '53', label: '53 (DNS)' },
    { value: '80', label: '80 (HTTP)' },
    { value: '110', label: '110 (POP3)' },
    { value: '143', label: '143 (IMAP)' },
    { value: '443', label: '443 (HTTPS)' },
    { value: '993', label: '993 (IMAPS)' },
    { value: '995', label: '995 (POP3S)' },
    { value: '1024:65535', label: '1024:65535 (High Ports)' },
    { value: '!80', label: '!80 (Not HTTP)' }
];

// Rule Keywords and Options
const RULE_KEYWORDS = {
    content: {
        description: 'Look for specific content in packet payload',
        syntax: 'content:"text_to_find"',
        example: 'content:"GET /admin"'
    },
    nocase: {
        description: 'Make content matching case-insensitive',
        syntax: 'nocase',
        example: 'content:"admin"; nocase;'
    },
    fast_pattern: {
        description: 'Use this content for fast pattern matching',
        syntax: 'fast_pattern',
        example: 'content:"malicious"; fast_pattern;'
    },
    distance: {
        description: 'Distance from previous content match',
        syntax: 'distance:bytes',
        example: 'distance:5'
    },
    within: {
        description: 'Content must be within X bytes of previous match',
        syntax: 'within:bytes',
        example: 'within:50'
    },
    offset: {
        description: 'Start looking at specific offset in packet',
        syntax: 'offset:bytes',
        example: 'offset:10'
    },
    depth: {
        description: 'Only look this deep into packet',
        syntax: 'depth:bytes',
        example: 'depth:100'
    },
    flow: {
        description: 'Only check packets in established connections',
        syntax: 'flow:to_server,established',
        example: 'flow:from_server,established'
    },
    dsize: {
        description: 'Match on packet payload size',
        syntax: 'dsize:>bytes or dsize:<bytes',
        example: 'dsize:>1000'
    },
    flags: {
        description: 'Match on TCP flags',
        syntax: 'flags:flags',
        example: 'flags:S'
    },
    threshold: {
        description: 'Rate limiting for rule triggering',
        syntax: 'threshold:type limit,track by_src,count 5,seconds 60',
        example: 'threshold:type both,track by_src,count 10,seconds 60'
    }
};

// Flow Keywords
const FLOW_OPTIONS = [
    { value: 'established', label: 'Established', description: 'Only established connections' },
    { value: 'stateless', label: 'Stateless', description: 'Don\'t consider connection state' },
    { value: 'to_client', label: 'To Client', description: 'Traffic going to client' },
    { value: 'to_server', label: 'To Server', description: 'Traffic going to server' },
    { value: 'from_client', label: 'From Client', description: 'Traffic coming from client' },
    { value: 'from_server', label: 'From Server', description: 'Traffic coming from server' }
];

// SID Ranges (for proper SID allocation)
const SID_RANGES = {
    RESERVED_MIN: 1,
    RESERVED_MAX: 999999,
    CUSTOM_MIN: 1000000,
    CUSTOM_MAX: 1999999,
    LOCAL_MIN: 2000000,
    LOCAL_MAX: 2999999,
    COMMUNITY_MIN: 3000000,
    COMMUNITY_MAX: 3999999
};

// Default Values for Rule Builder
const DEFAULTS = {
    action: 'alert',
    protocol: 'tcp',
    sourceIp: 'any',
    sourcePort: 'any',
    direction: '->',
    destIp: '$HOME_NET',
    destPort: 'any',
    msg: '',
    sid: SID_RANGES.CUSTOM_MIN,
    rev: 1,
    priority: 2,
    classtype: ''
};

// Optimization Patterns
const OPTIMIZATION_PATTERNS = {
    // Poor performance patterns to warn about
    INEFFICIENT_CONTENT: [
        { pattern: /content:\s*"[a-zA-Z]"\s*;/, message: 'Single character content matches are inefficient' },
        { pattern: /content:\s*"(the|and|for|are|but|not|you|all|can|had|was)"\s*;/i, message: 'Common words make poor content matches' },
        { pattern: /content:\s*"\s+"\s*;/, message: 'Whitespace-only content is inefficient' }
    ],
    
    // Missing optimizations
    MISSING_FAST_PATTERN: {
        condition: (rule) => rule.includes('content:') && !rule.includes('fast_pattern'),
        message: 'Consider adding fast_pattern to the most unique content'
    },
    
    MISSING_FLOW: {
        condition: (rule) => (rule.includes('tcp') || rule.includes('udp')) && !rule.includes('flow:'),
        message: 'Consider adding flow state checking for better performance'
    },
    
    // SID issues
    INVALID_SID: {
        condition: (rule) => {
            const sidMatch = rule.match(/sid:\s*(\d+)/);
            if (!sidMatch) return true;
            const sid = parseInt(sidMatch[1]);
            return sid < SID_RANGES.CUSTOM_MIN;
        },
        message: `SID should be >= ${SID_RANGES.CUSTOM_MIN} for custom rules`
    }
};

// Template Categories
const TEMPLATE_CATEGORIES = [
    { id: 'all', label: 'All Templates', icon: 'fas fa-th' },
    { id: 'web', label: 'Web Attacks', icon: 'fas fa-globe' },
    { id: 'network', label: 'Network', icon: 'fas fa-network-wired' },
    { id: 'malware', label: 'Malware', icon: 'fas fa-virus' },
    { id: 'recon', label: 'Reconnaissance', icon: 'fas fa-search' },
    { id: 'dos', label: 'DoS/DDoS', icon: 'fas fa-bomb' }
];

// File Extensions for Upload
const ALLOWED_FILE_EXTENSIONS = ['.rules', '.txt', '.conf'];

// Validation Patterns
const VALIDATION_PATTERNS = {
    IP_ADDRESS: /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/,
    CIDR_NOTATION: /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\/(?:[0-9]|[1-2][0-9]|3[0-2])$/,
    PORT_RANGE: /^(?:\d{1,5}(?::\d{1,5})?|any|!\d{1,5})$/,
    SID_NUMBER: /^\d{7,10}$/,
    REVISION_NUMBER: /^\d+$/,
    NETWORK_VARIABLE: /^\$[A-Z_]+$/
};

// Error Messages
const ERROR_MESSAGES = {
    INVALID_IP: 'Invalid IP address format',
    INVALID_CIDR: 'Invalid CIDR notation',
    INVALID_PORT: 'Invalid port or port range',
    INVALID_SID: 'SID must be a number between 1000000-9999999999',
    INVALID_REV: 'Revision must be a positive number',
    MISSING_MSG: 'Message is required',
    MISSING_SID: 'SID is required',
    DUPLICATE_SID: 'SID already exists in rule set',
    INVALID_CONTENT: 'Content cannot be empty if specified'
};

// Success Messages
const SUCCESS_MESSAGES = {
    RULE_COPIED: 'Rule copied to clipboard!',
    RULES_COPIED: 'Optimized rules copied to clipboard!',
    FILE_DOWNLOADED: 'Rules file downloaded successfully!',
    RULES_OPTIMIZED: 'Rules optimized successfully!',
    TEMPLATE_LOADED: 'Template loaded into rule builder!'
};

// Regular Expressions for Rule Parsing
const RULE_REGEX = {
    FULL_RULE: /^(alert|log|pass|drop|reject)\s+(tcp|udp|icmp|ip)\s+(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s+\((.+)\)$/,
    SID_EXTRACT: /sid:\s*(\d+)/i,
    MSG_EXTRACT: /msg:\s*"([^"]+)"/i,
    CONTENT_EXTRACT: /content:\s*"([^"]+)"/gi,
    CLASSTYPE_EXTRACT: /classtype:\s*([^;]+)/i,
    PRIORITY_EXTRACT: /priority:\s*(\d+)/i,
    REV_EXTRACT: /rev:\s*(\d+)/i
};

// Export all constants for use in other modules
if (typeof module !== 'undefined' && module.exports) {
    // Node.js environment
    module.exports = {
        RULE_ACTIONS,
        PROTOCOLS,
        DIRECTIONS,
        CLASSIFICATIONS,
        PRIORITIES,
        NETWORK_VARIABLES,
        COMMON_PORTS,
        RULE_KEYWORDS,
        FLOW_OPTIONS,
        SID_RANGES,
        DEFAULTS,
        OPTIMIZATION_PATTERNS,
        TEMPLATE_CATEGORIES,
        ALLOWED_FILE_EXTENSIONS,
        VALIDATION_PATTERNS,
        ERROR_MESSAGES,
        SUCCESS_MESSAGES,
        RULE_REGEX
    };
}

// Browser environment - constants are available globally
console.log('Snort Rule Builder Constants Loaded');

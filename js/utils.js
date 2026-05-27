// ==================================================
// SNORT RULE BUILDER UTILITY FUNCTIONS
// Helper functions used across the application
// ==================================================

/**
 * Generate a unique SID for new rules
 * @param {Array} existingSids - Array of existing SIDs to avoid duplicates
 * @returns {number} - New unique SID
 */
function generateUniqueSID(existingSids = []) {
    let newSid = SID_RANGES.CUSTOM_MIN;
    
    // Find the highest existing SID and increment
    if (existingSids.length > 0) {
        const maxSid = Math.max(...existingSids.filter(sid => sid >= SID_RANGES.CUSTOM_MIN));
        newSid = Math.max(SID_RANGES.CUSTOM_MIN, maxSid + 1);
    }
    
    // Ensure we don't exceed the custom range
    if (newSid > SID_RANGES.CUSTOM_MAX) {
        newSid = SID_RANGES.CUSTOM_MIN;
    }
    
    return newSid;
}

/**
 * Validate IP address or network variable
 * @param {string} input - IP address, CIDR, or network variable to validate
 * @returns {Object} - {valid: boolean, message: string}
 */
function validateIPInput(input) {
    if (!input || input.trim() === '') {
        return { valid: false, message: 'IP address cannot be empty' };
    }

    const trimmed = input.trim();
    
    // Check for network variables
    if (trimmed.startsWith('$') || trimmed === 'any' || trimmed.startsWith('!')) {
        return { valid: true, message: '' };
    }
    
    // Check for IP address
    if (VALIDATION_PATTERNS.IP_ADDRESS.test(trimmed)) {
        return { valid: true, message: '' };
    }
    
    // Check for CIDR notation
    if (VALIDATION_PATTERNS.CIDR_NOTATION.test(trimmed)) {
        return { valid: true, message: '' };
    }
    
    return { valid: false, message: ERROR_MESSAGES.INVALID_IP };
}

/**
 * Validate port input
 * @param {string} input - Port, port range, or 'any'
 * @returns {Object} - {valid: boolean, message: string}
 */
function validatePortInput(input) {
    if (!input || input.trim() === '') {
        return { valid: false, message: 'Port cannot be empty' };
    }

    const trimmed = input.trim();
    
    // Check for 'any' or negation
    if (trimmed === 'any' || trimmed.startsWith('!')) {
        return { valid: true, message: '' };
    }
    
    // Check for port range (e.g., 1024:65535)
    if (trimmed.includes(':')) {
        const [start, end] = trimmed.split(':');
        const startPort = parseInt(start);
        const endPort = parseInt(end);
        
        if (isNaN(startPort) || isNaN(endPort) || startPort < 1 || endPort > 65535 || startPort > endPort) {
            return { valid: false, message: 'Invalid port range' };
        }
        return { valid: true, message: '' };
    }
    
    // Check for single port
    const port = parseInt(trimmed);
    if (isNaN(port) || port < 1 || port > 65535) {
        return { valid: false, message: ERROR_MESSAGES.INVALID_PORT };
    }
    
    return { valid: true, message: '' };
}

/**
 * Validate SID
 * @param {string|number} sid - SID to validate
 * @returns {Object} - {valid: boolean, message: string}
 */
function validateSID(sid) {
    const numSid = parseInt(sid);
    
    if (isNaN(numSid)) {
        return { valid: false, message: ERROR_MESSAGES.INVALID_SID };
    }
    
    if (numSid < SID_RANGES.CUSTOM_MIN || numSid > 9999999999) {
        return { valid: false, message: ERROR_MESSAGES.INVALID_SID };
    }
    
    return { valid: true, message: '' };
}

/**
 * Parse a Snort rule string into components
 * @param {string} ruleString - Complete Snort rule
 * @returns {Object} - Parsed rule components or null if invalid
 */
function parseSnortRule(ruleString) {
    if (!ruleString || typeof ruleString !== 'string') {
        return null;
    }

    const rule = ruleString.trim();
    const match = rule.match(RULE_REGEX.FULL_RULE);
    
    if (!match) {
        return null;
    }

    const [, action, protocol, sourceIp, sourcePort, direction, destIp, destPort, options] = match;
    
    // Extract options
    const sidMatch = options.match(RULE_REGEX.SID_EXTRACT);
    const msgMatch = options.match(RULE_REGEX.MSG_EXTRACT);
    const classtypeMatch = options.match(RULE_REGEX.CLASSTYPE_EXTRACT);
    const priorityMatch = options.match(RULE_REGEX.PRIORITY_EXTRACT);
    const revMatch = options.match(RULE_REGEX.REV_EXTRACT);
    const contentMatches = Array.from(options.matchAll(RULE_REGEX.CONTENT_EXTRACT));

    return {
        action,
        protocol,
        sourceIp,
        sourcePort,
        direction,
        destIp,
        destPort,
        msg: msgMatch ? msgMatch[1] : '',
        sid: sidMatch ? parseInt(sidMatch[1]) : null,
        rev: revMatch ? parseInt(revMatch[1]) : 1,
        classtype: classtypeMatch ? classtypeMatch[1].trim() : '',
        priority: priorityMatch ? parseInt(priorityMatch[1]) : null,
        content: contentMatches.map(match => match[1]),
        hasNocase: options.includes('nocase'),
        hasFastPattern: options.includes('fast_pattern'),
        hasFlow: options.includes('flow:'),
        rawOptions: options
    };
}

/**
 * Format a rule string with proper spacing and structure
 * @param {string} ruleString - Raw rule string
 * @returns {string} - Formatted rule string
 */
function formatRuleString(ruleString) {
    if (!ruleString) return '';
    
    // Remove extra whitespace
    let formatted = ruleString.replace(/\s+/g, ' ').trim();
    
    // Ensure proper spacing around parentheses
    formatted = formatted.replace(/\(\s*/g, '(').replace(/\s*\)/g, ')');
    
    // Ensure semicolons have proper spacing
    formatted = formatted.replace(/\s*;\s*/g, '; ');
    
    // Fix final semicolon spacing
    formatted = formatted.replace(/;\s*\)$/, ';)');
    
    return formatted;
}

/**
 * Extract all SIDs from a rule set
 * @param {string} rulesText - Multiple rules as text
 * @returns {Array} - Array of SID numbers
 */
function extractSIDsFromRules(rulesText) {
    if (!rulesText) return [];
    
    const sids = [];
    const lines = rulesText.split('\n');
    
    lines.forEach(line => {
        const sidMatch = line.match(RULE_REGEX.SID_EXTRACT);
        if (sidMatch) {
            sids.push(parseInt(sidMatch[1]));
        }
    });
    
    return sids;
}

/**
 * Find duplicate rules in a rule set
 * @param {string} rulesText - Multiple rules as text
 * @returns {Array} - Array of duplicate rule objects
 */
function findDuplicateRules(rulesText) {
    if (!rulesText) return [];
    
    const lines = rulesText.split('\n').filter(line => 
        line.trim() && !line.trim().startsWith('#')
    );
    
    const seen = new Map();
    const duplicates = [];
    
    lines.forEach((line, index) => {
        // Normalize the rule for comparison (remove SID, rev, msg differences)
        const parsed = parseSnortRule(line);
        if (!parsed) return;
        
        const signature = `${parsed.action}|${parsed.protocol}|${parsed.sourceIp}|${parsed.sourcePort}|${parsed.direction}|${parsed.destIp}|${parsed.destPort}|${parsed.content.join('|')}`;
        
        if (seen.has(signature)) {
            duplicates.push({
                lineNumber: index + 1,
                rule: line,
                duplicateOf: seen.get(signature).lineNumber,
                sid: parsed.sid
            });
        } else {
            seen.set(signature, { lineNumber: index + 1, rule: line });
        }
    });
    
    return duplicates;
}

/**
 * Find SID conflicts in a rule set
 * @param {string} rulesText - Multiple rules as text
 * @returns {Array} - Array of conflicting SID objects
 */
function findSIDConflicts(rulesText) {
    if (!rulesText) return [];
    
    const lines = rulesText.split('\n').filter(line => 
        line.trim() && !line.trim().startsWith('#')
    );
    
    const sidMap = new Map();
    const conflicts = [];
    
    lines.forEach((line, index) => {
        const sidMatch = line.match(RULE_REGEX.SID_EXTRACT);
        if (sidMatch) {
            const sid = parseInt(sidMatch[1]);
            if (sidMap.has(sid)) {
                conflicts.push({
                    sid,
                    lineNumber: index + 1,
                    rule: line,
                    conflictsWith: sidMap.get(sid).lineNumber
                });
            } else {
                sidMap.set(sid, { lineNumber: index + 1, rule: line });
            }
        }
    });
    
    return conflicts;
}

/**
 * Copy text to clipboard
 * @param {string} text - Text to copy
 * @returns {Promise<boolean>} - Success status
 */
async function copyToClipboard(text) {
    try {
        if (navigator.clipboard && window.isSecureContext) {
            await navigator.clipboard.writeText(text);
            return true;
        } else {
            // Fallback method for older browsers
            const textArea = document.createElement('textarea');
            textArea.value = text;
            textArea.style.position = 'fixed';
            textArea.style.left = '-999999px';
            textArea.style.top = '-999999px';
            document.body.appendChild(textArea);
            textArea.focus();
            textArea.select();
            
            const success = document.execCommand('copy');
            document.body.removeChild(textArea);
            return success;
        }
    } catch (err) {
        console.error('Failed to copy text: ', err);
        return false;
    }
}

/**
 * Download text as a file
 * @param {string} content - File content
 * @param {string} filename - Name of the file
 * @param {string} mimeType - MIME type of the file
 */
function downloadAsFile(content, filename, mimeType = 'text/plain') {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.style.display = 'none';
    
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    
    // Clean up the URL object
    setTimeout(() => URL.revokeObjectURL(url), 100);
}

/**
 * Show a temporary message to the user
 * @param {string} message - Message to display
 * @param {string} type - Message type: 'success', 'error', 'warning'
 * @param {number} duration - Duration in milliseconds
 */
function showMessage(message, type = 'success', duration = 3000) {
    // Remove any existing messages
    const existingMessage = document.querySelector('.message');
    if (existingMessage) {
        existingMessage.remove();
    }
    
    // Create message element
    const messageEl = document.createElement('div');
    messageEl.className = `message message-${type} fade-in`;
    
    // Add appropriate icon
    const icons = {
        success: 'fas fa-check-circle',
        error: 'fas fa-exclamation-circle',
        warning: 'fas fa-exclamation-triangle'
    };
    
    messageEl.innerHTML = `
        <i class="${icons[type]}"></i>
        <span>${message}</span>
    `;
    
    // Insert at top of active tab pane
    const activePane = document.querySelector('.tab-pane.active');
    if (activePane) {
        activePane.insertBefore(messageEl, activePane.firstChild);
    }
    
    // Auto-remove after duration
    setTimeout(() => {
        if (messageEl.parentNode) {
            messageEl.style.opacity = '0';
            setTimeout(() => messageEl.remove(), 300);
        }
    }, duration);
}

/**
 * Debounce function to limit how often a function can be called
 * @param {Function} func - Function to debounce
 * @param {number} wait - Wait time in milliseconds
 * @returns {Function} - Debounced function
 */
function debounce(func, wait) {
    let timeout;
    return function executedFunction(...args) {
        const later = () => {
            clearTimeout(timeout);
            func(...args);
        };
        clearTimeout(timeout);
        timeout = setTimeout(later, wait);
    };
}

/**
 * Sanitize HTML to prevent XSS
 * @param {string} html - HTML string to sanitize
 * @returns {string} - Sanitized HTML
 */
function sanitizeHTML(html) {
    const div = document.createElement('div');
    div.textContent = html;
    return div.innerHTML;
}

/**
 * Format file size for display
 * @param {number} bytes - File size in bytes
 * @returns {string} - Formatted file size
 */
function formatFileSize(bytes) {
    if (bytes === 0) return '0 Bytes';
    
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

/**
 * Check if a file has an allowed extension
 * @param {string} filename - Name of the file
 * @returns {boolean} - Whether the file extension is allowed
 */
function isAllowedFileType(filename) {
    const ext = filename.toLowerCase().substring(filename.lastIndexOf('.'));
    return ALLOWED_FILE_EXTENSIONS.includes(ext);
}

/**
 * Generate a timestamp string for file naming
 * @returns {string} - Timestamp in YYYYMMDD_HHMMSS format
 */
function generateTimestamp() {
    const now = new Date();
    const year = now.getFullYear();
    const month = String(now.getMonth() + 1).padStart(2, '0');
    const day = String(now.getDate()).padStart(2, '0');
    const hours = String(now.getHours()).padStart(2, '0');
    const minutes = String(now.getMinutes()).padStart(2, '0');
    const seconds = String(now.getSeconds()).padStart(2, '0');
    
    return `${year}${month}${day}_${hours}${minutes}${seconds}`;
}

/**
 * Validate form data before rule generation
 * @param {Object} formData - Form data object
 * @returns {Object} - {valid: boolean, errors: Array}
 */
function validateFormData(formData) {
    const errors = [];
    
    // Validate message
    if (!formData.msg || formData.msg.trim() === '') {
        errors.push(ERROR_MESSAGES.MISSING_MSG);
    }
    
    // Validate SID
    if (!formData.sid) {
        errors.push(ERROR_MESSAGES.MISSING_SID);
    } else {
        const sidValidation = validateSID(formData.sid);
        if (!sidValidation.valid) {
            errors.push(sidValidation.message);
        }
    }
    
    // Validate IPs
    const sourceIpValidation = validateIPInput(formData.sourceIp);
    if (!sourceIpValidation.valid) {
        errors.push(`Source IP: ${sourceIpValidation.message}`);
    }
    
    const destIpValidation = validateIPInput(formData.destIp);
    if (!destIpValidation.valid) {
        errors.push(`Destination IP: ${destIpValidation.message}`);
    }
    
    // Validate ports
    const sourcePortValidation = validatePortInput(formData.sourcePort);
    if (!sourcePortValidation.valid) {
        errors.push(`Source Port: ${sourcePortValidation.message}`);
    }
    
    const destPortValidation = validatePortInput(formData.destPort);
    if (!destPortValidation.valid) {
        errors.push(`Destination Port: ${destPortValidation.message}`);
    }
    
    // Validate revision
    if (formData.rev && isNaN(parseInt(formData.rev))) {
        errors.push(ERROR_MESSAGES.INVALID_REV);
    }
    
    return {
        valid: errors.length === 0,
        errors
    };
}

// Export utility functions
if (typeof module !== 'undefined' && module.exports) {
    // Node.js environment
    module.exports = {
        generateUniqueSID,
        validateIPInput,
        validatePortInput,
        validateSID,
        parseSnortRule,
        formatRuleString,
        extractSIDsFromRules,
        findDuplicateRules,
        findSIDConflicts,
        copyToClipboard,
        downloadAsFile,
        showMessage,
        debounce,
        sanitizeHTML,
        formatFileSize,
        isAllowedFileType,
        generateTimestamp,
        validateFormData
    };
}

console.log('Snort Rule Builder Utilities Loaded');

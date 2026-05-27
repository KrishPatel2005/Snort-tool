// ==================================================
// SNORT RULE BUILDER MODULE
// Handles visual rule creation and real-time preview
// ==================================================

/**
 * Rule Builder Class - Manages the visual rule creation interface
 */
class RuleBuilder {
    constructor() {
        this.formElements = {};
        this.currentRule = '';
        this.existingSids = [];
        this.init();
    }

    /**
     * Initialize the rule builder
     */
    init() {
        this.cacheFormElements();
        this.bindEvents();
        this.populateDropdowns();
        this.setDefaults();
        this.generatePreview();
    }

    /**
     * Cache form elements for better performance
     */
    cacheFormElements() {
        this.formElements = {
            action: document.getElementById('action'),
            protocol: document.getElementById('protocol'),
            sourceIp: document.getElementById('source-ip'),
            sourcePort: document.getElementById('source-port'),
            direction: document.getElementById('direction'),
            destIp: document.getElementById('dest-ip'),
            destPort: document.getElementById('dest-port'),
            msg: document.getElementById('msg'),
            sid: document.getElementById('sid'),
            rev: document.getElementById('rev'),
            content: document.getElementById('content'),
            nocase: document.getElementById('nocase'),
            fastPattern: document.getElementById('fast-pattern'),
            flowEstablished: document.getElementById('flow-established'),
            flowToServer: document.getElementById('flow-to-server'),
            classtype: document.getElementById('classtype'),
            priority: document.getElementById('priority'),
            generatedRule: document.getElementById('generated-rule'),
            advancedSection: document.querySelector('.advanced-section h3'),
            advancedContent: document.querySelector('.advanced-content')
        };
    }

    /**
     * Bind event listeners
     */
    bindEvents() {
        // Real-time rule generation as user types
        const inputs = ['action', 'protocol', 'sourceIp', 'sourcePort', 'direction', 
                       'destIp', 'destPort', 'msg', 'sid', 'rev', 'content', 'classtype', 'priority'];
        
        inputs.forEach(inputId => {
            if (this.formElements[inputId]) {
                this.formElements[inputId].addEventListener('input', 
                    debounce(() => this.generatePreview(), 300)
                );
                this.formElements[inputId].addEventListener('change', () => this.generatePreview());
            }
        });

        // Checkbox changes
        const checkboxes = ['nocase', 'fastPattern', 'flowEstablished', 'flowToServer'];
        checkboxes.forEach(checkboxId => {
            if (this.formElements[checkboxId]) {
                this.formElements[checkboxId].addEventListener('change', () => this.generatePreview());
            }
        });

        // Advanced section toggle
        if (this.formElements.advancedSection) {
            this.formElements.advancedSection.addEventListener('click', () => this.toggleAdvancedSection());
        }

        // Action buttons
        document.getElementById('copy-rule')?.addEventListener('click', () => this.copyRule());
        document.getElementById('download-rule')?.addEventListener('click', () => this.downloadRule());
        document.getElementById('clear-builder')?.addEventListener('click', () => this.clearForm());

        // Auto-generate SID when message changes
        this.formElements.msg?.addEventListener('input', debounce(() => this.autoGenerateSID(), 500));
    }

    /**
     * Populate dropdown options
     */
    populateDropdowns() {
        // Action dropdown
        if (this.formElements.action) {
            RULE_ACTIONS.forEach(action => {
                const option = document.createElement('option');
                option.value = action.value;
                option.textContent = action.label;
                option.title = action.description;
                this.formElements.action.appendChild(option);
            });
        }

        // Protocol dropdown
        if (this.formElements.protocol) {
            PROTOCOLS.forEach(protocol => {
                const option = document.createElement('option');
                option.value = protocol.value;
                option.textContent = protocol.label;
                option.title = protocol.description;
                this.formElements.protocol.appendChild(option);
            });
        }

        // Direction dropdown
        if (this.formElements.direction) {
            DIRECTIONS.forEach(direction => {
                const option = document.createElement('option');
                option.value = direction.value;
                option.innerHTML = direction.label;
                option.title = direction.description;
                this.formElements.direction.appendChild(option);
            });
        }

        // Classification dropdown
        if (this.formElements.classtype) {
            // Add empty option first
            const emptyOption = document.createElement('option');
            emptyOption.value = '';
            emptyOption.textContent = 'None';
            this.formElements.classtype.appendChild(emptyOption);

            CLASSIFICATIONS.forEach(classification => {
                const option = document.createElement('option');
                option.value = classification.value;
                option.textContent = classification.label;
                option.title = `Priority: ${classification.priority}`;
                this.formElements.classtype.appendChild(option);
            });
        }

        // Priority dropdown
        if (this.formElements.priority) {
            // Add empty option first
            const emptyOption = document.createElement('option');
            emptyOption.value = '';
            emptyOption.textContent = 'Default';
            this.formElements.priority.appendChild(emptyOption);

            PRIORITIES.forEach(priority => {
                const option = document.createElement('option');
                option.value = priority.value;
                option.textContent = priority.label;
                option.title = priority.description;
                this.formElements.priority.appendChild(option);
            });
        }
    }

    /**
     * Set default values
     */
    setDefaults() {
        Object.keys(DEFAULTS).forEach(key => {
            const element = this.formElements[key];
            if (element) {
                element.value = DEFAULTS[key];
            }
        });

        // Generate initial SID
        this.autoGenerateSID();
    }

    /**
     * Auto-generate unique SID
     */
    autoGenerateSID() {
        if (this.formElements.sid && (!this.formElements.sid.value || this.formElements.sid.value === '')) {
            const newSid = generateUniqueSID(this.existingSids);
            this.formElements.sid.value = newSid;
            this.existingSids.push(newSid);
        }
    }

    /**
     * Generate rule preview in real-time
     */
    generatePreview() {
        try {
            const formData = this.collectFormData();
            const rule = this.buildRuleString(formData);
            
            this.currentRule = rule;
            
            if (this.formElements.generatedRule) {
                this.formElements.generatedRule.value = rule;
                this.formElements.generatedRule.style.color = '#333';
            }

            // Validate the rule and show warnings
            this.validateAndShowWarnings(formData, rule);

        } catch (error) {
            console.error('Error generating rule preview:', error);
            if (this.formElements.generatedRule) {
                this.formElements.generatedRule.value = 'Error generating rule';
                this.formElements.generatedRule.style.color = '#dc3545';
            }
        }
    }

    /**
     * Collect form data into an object
     */
    collectFormData() {
        return {
            action: this.formElements.action?.value || 'alert',
            protocol: this.formElements.protocol?.value || 'tcp',
            sourceIp: this.formElements.sourceIp?.value || 'any',
            sourcePort: this.formElements.sourcePort?.value || 'any',
            direction: this.formElements.direction?.value || '->',
            destIp: this.formElements.destIp?.value || '$HOME_NET',
            destPort: this.formElements.destPort?.value || 'any',
            msg: this.formElements.msg?.value || '',
            sid: this.formElements.sid?.value || '',
            rev: this.formElements.rev?.value || '1',
            content: this.formElements.content?.value || '',
            nocase: this.formElements.nocase?.checked || false,
            fastPattern: this.formElements.fastPattern?.checked || false,
            flowEstablished: this.formElements.flowEstablished?.checked || false,
            flowToServer: this.formElements.flowToServer?.checked || false,
            classtype: this.formElements.classtype?.value || '',
            priority: this.formElements.priority?.value || ''
        };
    }

    /**
     * Build complete rule string from form data
     */
    buildRuleString(data) {
        // Validate required fields
        if (!data.msg.trim()) {
            return 'Error: Message is required';
        }
        
        if (!data.sid) {
            return 'Error: SID is required';
        }

        // Build rule header
        const header = `${data.action} ${data.protocol} ${data.sourceIp} ${data.sourcePort} ${data.direction} ${data.destIp} ${data.destPort}`;
        
        // Build rule options
        const options = [];
        
        // Message (required)
        options.push(`msg:"${data.msg}"`);
        
        // Content matching
        if (data.content.trim()) {
            let contentOption = `content:"${data.content}"`;
            options.push(contentOption);
            
            // Add nocase if checked
            if (data.nocase) {
                options.push('nocase');
            }
            
            // Add fast_pattern if checked
            if (data.fastPattern) {
                options.push('fast_pattern');
            }
        }
        
        // Flow options
        if (data.flowEstablished || data.flowToServer) {
            const flowParts = [];
            if (data.flowEstablished) {
                flowParts.push('established');
            }
            if (data.flowToServer) {
                flowParts.push('to_server');
            }
            options.push(`flow:${flowParts.join(',')}`);
        }
        
        // Classification
        if (data.classtype) {
            options.push(`classtype:${data.classtype}`);
        }
        
        // Priority
        if (data.priority) {
            options.push(`priority:${data.priority}`);
        }
        
        // SID (required)
        options.push(`sid:${data.sid}`);
        
        // Revision
        options.push(`rev:${data.rev}`);
        
        // Combine header and options
        const rule = `${header} (${options.join('; ')};)`;
        
        return formatRuleString(rule);
    }

    /**
     * Validate rule and show warnings
     */
    validateAndShowWarnings(formData, rule) {
        const validation = validateFormData(formData);
        
        // Remove existing warning messages
        const existingWarnings = document.querySelectorAll('.rule-warning');
        existingWarnings.forEach(warning => warning.remove());
        
        if (!validation.valid) {
            // Show validation errors
            const warningDiv = document.createElement('div');
            warningDiv.className = 'rule-warning message message-error';
            warningDiv.innerHTML = `
                <i class="fas fa-exclamation-triangle"></i>
                <div>
                    <strong>Validation Errors:</strong>
                    <ul style="margin: 0.5rem 0 0 1rem;">
                        ${validation.errors.map(error => `<li>${error}</li>`).join('')}
                    </ul>
                </div>
            `;
            
            const outputSection = document.querySelector('.output-section');
            if (outputSection) {
                outputSection.insertBefore(warningDiv, outputSection.firstChild);
            }
        }
        
        // Check for performance warnings
        this.checkPerformanceWarnings(rule);
    }

    /**
     * Check for performance-related warnings
     */
    checkPerformanceWarnings(rule) {
        const warnings = [];
        
        // Check for inefficient content patterns
        OPTIMIZATION_PATTERNS.INEFFICIENT_CONTENT.forEach(pattern => {
            if (pattern.pattern.test(rule)) {
                warnings.push(pattern.message);
            }
        });
        
        // Check for missing fast_pattern
        if (OPTIMIZATION_PATTERNS.MISSING_FAST_PATTERN.condition(rule)) {
            warnings.push(OPTIMIZATION_PATTERNS.MISSING_FAST_PATTERN.message);
        }
        
        // Check for missing flow
        if (OPTIMIZATION_PATTERNS.MISSING_FLOW.condition(rule)) {
            warnings.push(OPTIMIZATION_PATTERNS.MISSING_FLOW.message);
        }
        
        // Show performance warnings
        if (warnings.length > 0) {
            const warningDiv = document.createElement('div');
            warningDiv.className = 'rule-warning message message-warning';
            warningDiv.innerHTML = `
                <i class="fas fa-lightbulb"></i>
                <div>
                    <strong>Performance Recommendations:</strong>
                    <ul style="margin: 0.5rem 0 0 1rem;">
                        ${warnings.map(warning => `<li>${warning}</li>`).join('')}
                    </ul>
                </div>
            `;
            
            const outputSection = document.querySelector('.output-section');
            if (outputSection) {
                outputSection.appendChild(warningDiv);
            }
        }
    }

    /**
     * Toggle advanced options section
     */
    toggleAdvancedSection() {
        if (this.formElements.advancedContent) {
            const isVisible = this.formElements.advancedContent.style.display !== 'none';
            this.formElements.advancedContent.style.display = isVisible ? 'none' : 'block';
            
            // Update arrow icon
            const icon = this.formElements.advancedSection.querySelector('i');
            if (icon) {
                icon.className = isVisible ? 'fas fa-caret-down' : 'fas fa-caret-up';
            }
            
            // Update section class for animation
            if (!isVisible) {
                this.formElements.advancedSection.classList.add('expanded');
            } else {
                this.formElements.advancedSection.classList.remove('expanded');
            }
        }
    }

    /**
     * Copy generated rule to clipboard
     */
    async copyRule() {
        if (!this.currentRule || this.currentRule.startsWith('Error:')) {
            showMessage('No valid rule to copy', 'error');
            return;
        }

        const success = await copyToClipboard(this.currentRule);
        if (success) {
            showMessage(SUCCESS_MESSAGES.RULE_COPIED, 'success');
        } else {
            showMessage('Failed to copy rule to clipboard', 'error');
        }
    }

    /**
     * Download rule as .rules file
     */
    downloadRule() {
        if (!this.currentRule || this.currentRule.startsWith('Error:')) {
            showMessage('No valid rule to download', 'error');
            return;
        }

        const timestamp = generateTimestamp();
        const filename = `snort_rule_${timestamp}.rules`;
        const content = `# Snort Rule Generated by Rule Builder\n# Generated on: ${new Date().toLocaleString()}\n\n${this.currentRule}\n`;
        
        downloadAsFile(content, filename, 'text/plain');
        showMessage(SUCCESS_MESSAGES.FILE_DOWNLOADED, 'success');
    }

    /**
     * Clear all form fields and reset to defaults
     */
    clearForm() {
        // Confirm before clearing
        if (this.currentRule && !confirm('Are you sure you want to clear all fields?')) {
            return;
        }

        // Reset all form elements to defaults
        this.setDefaults();
        
        // Clear checkboxes
        const checkboxes = ['nocase', 'fastPattern', 'flowEstablished', 'flowToServer'];
        checkboxes.forEach(checkboxId => {
            if (this.formElements[checkboxId]) {
                this.formElements[checkboxId].checked = false;
            }
        });

        // Clear optional fields
        if (this.formElements.content) this.formElements.content.value = '';
        if (this.formElements.msg) this.formElements.msg.value = '';
        if (this.formElements.classtype) this.formElements.classtype.value = '';
        if (this.formElements.priority) this.formElements.priority.value = '';

        // Generate new SID
        this.formElements.sid.value = '';
        this.autoGenerateSID();

        // Regenerate preview
        this.generatePreview();

        // Remove any warning messages
        const warnings = document.querySelectorAll('.rule-warning');
        warnings.forEach(warning => warning.remove());

        showMessage('Form cleared and reset to defaults', 'success');
    }

    /**
     * Load template rule into the builder
     */
    loadTemplate(templateRule) {
        try {
            const parsed = parseSnortRule(templateRule);
            if (!parsed) {
                showMessage('Invalid template rule format', 'error');
                return;
            }

            // Populate form with parsed data
            this.formElements.action.value = parsed.action;
            this.formElements.protocol.value = parsed.protocol;
            this.formElements.sourceIp.value = parsed.sourceIp;
            this.formElements.sourcePort.value = parsed.sourcePort;
            this.formElements.direction.value = parsed.direction;
            this.formElements.destIp.value = parsed.destIp;
            this.formElements.destPort.value = parsed.destPort;
            this.formElements.msg.value = parsed.msg;
            
            // Generate new SID for the template
            this.formElements.sid.value = generateUniqueSID(this.existingSids);
            this.formElements.rev.value = parsed.rev || 1;

            // Set content and options
            if (parsed.content && parsed.content.length > 0) {
                this.formElements.content.value = parsed.content[0]; // Use first content
            }
            
            this.formElements.nocase.checked = parsed.hasNocase;
            this.formElements.fastPattern.checked = parsed.hasFastPattern;
            this.formElements.flowEstablished.checked = parsed.hasFlow;
            
            if (parsed.classtype) {
                this.formElements.classtype.value = parsed.classtype;
            }
            
            if (parsed.priority) {
                this.formElements.priority.value = parsed.priority;
            }

            // Regenerate preview
            this.generatePreview();

            showMessage(SUCCESS_MESSAGES.TEMPLATE_LOADED, 'success');

        } catch (error) {
            console.error('Error loading template:', error);
            showMessage('Error loading template rule', 'error');
        }
    }

    /**
     * Update existing SIDs list (for duplicate prevention)
     */
    updateExistingSids(sids) {
        this.existingSids = sids || [];
    }
}

// Initialize rule builder when DOM is loaded
let ruleBuilder;

document.addEventListener('DOMContentLoaded', () => {
    ruleBuilder = new RuleBuilder();
});

// Export for use in other modules
if (typeof module !== 'undefined' && module.exports) {
    module.exports = RuleBuilder;
}

console.log('Snort Rule Builder Module Loaded');

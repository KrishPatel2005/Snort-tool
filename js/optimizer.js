// ==================================================
// SNORT RULE OPTIMIZER MODULE
// Handles bulk rule optimization and analysis
// ==================================================

/**
 * Rule Optimizer Class - Manages rule optimization and bulk processing
 */
class RuleOptimizer {
    constructor() {
        this.originalRules = [];
        this.optimizedRules = [];
        this.analysisResults = {
            duplicatesFound: 0,
            sidConflicts: 0,
            performanceIssues: 0,
            totalOptimizations: 0
        };
        this.init();
    }

    /**
     * Initialize the optimizer
     */
    init() {
        this.bindEvents();
        this.setupFileUpload();
    }

    /**
     * Bind event listeners
     */
    bindEvents() {
        // Input method switching
        document.querySelectorAll('.method-btn').forEach(btn => {
            btn.addEventListener('click', (e) => this.switchInputMethod(e.target.dataset.method));
        });

        // Optimize button
        document.getElementById('optimize-btn')?.addEventListener('click', () => this.optimizeRules());

        // Copy and download buttons
        document.getElementById('copy-optimized')?.addEventListener('click', () => this.copyOptimizedRules());
        document.getElementById('download-optimized')?.addEventListener('click', () => this.downloadOptimizedRules());
    }

    /**
     * Setup file upload functionality
     */
    setupFileUpload() {
        const uploadZone = document.getElementById('upload-zone');
        const fileInput = document.getElementById('file-input');

        if (!uploadZone || !fileInput) return;

        // Click to browse
        uploadZone.addEventListener('click', () => fileInput.click());

        // File input change
        fileInput.addEventListener('change', (e) => {
            if (e.target.files.length > 0) {
                this.handleFileUpload(e.target.files[0]);
            }
        });

        // Drag and drop functionality
        uploadZone.addEventListener('dragover', (e) => {
            e.preventDefault();
            uploadZone.classList.add('dragover');
        });

        uploadZone.addEventListener('dragleave', (e) => {
            e.preventDefault();
            uploadZone.classList.remove('dragover');
        });

        uploadZone.addEventListener('drop', (e) => {
            e.preventDefault();
            uploadZone.classList.remove('dragover');
            
            const files = e.dataTransfer.files;
            if (files.length > 0) {
                this.handleFileUpload(files[0]);
            }
        });
    }

    /**
     * Switch between paste and upload input methods
     */
    switchInputMethod(method) {
        // Update button states
        document.querySelectorAll('.method-btn').forEach(btn => {
            btn.classList.remove('active');
        });
        document.querySelector(`[data-method="${method}"]`).classList.add('active');

        // Show/hide input methods
        document.querySelectorAll('.input-method').forEach(methodEl => {
            methodEl.classList.remove('active');
        });
        document.getElementById(`${method}-method`).classList.add('active');
    }

    /**
     * Handle file upload
     */
    async handleFileUpload(file) {
        if (!isAllowedFileType(file.name)) {
            showMessage('Invalid file type. Please upload .rules or .txt files only.', 'error');
            return;
        }

        if (file.size > 10 * 1024 * 1024) { // 10MB limit
            showMessage('File too large. Maximum size is 10MB.', 'error');
            return;
        }

        try {
            const content = await this.readFileContent(file);
            document.getElementById('rules-input').value = content;
            showMessage(`File "${file.name}" loaded successfully (${formatFileSize(file.size)})`, 'success');
        } catch (error) {
            console.error('Error reading file:', error);
            showMessage('Error reading file. Please try again.', 'error');
        }
    }

    /**
     * Read file content as text
     */
    readFileContent(file) {
        return new Promise((resolve, reject) => {
            const reader = new FileReader();
            reader.onload = (e) => resolve(e.target.result);
            reader.onerror = () => reject(new Error('Failed to read file'));
            reader.readAsText(file);
        });
    }

    /**
     * Main optimization function
     */
    optimizeRules() {
        const inputText = document.getElementById('rules-input').value;
        
        if (!inputText.trim()) {
            showMessage('Please enter some rules to optimize', 'error');
            return;
        }

        // Show loading state
        this.showLoadingState(true);

        // Reset analysis results
        this.resetAnalysisResults();

        try {
            // Parse input rules
            this.originalRules = this.parseInputRules(inputText);
            
            if (this.originalRules.length === 0) {
                showMessage('No valid rules found in input', 'error');
                this.showLoadingState(false);
                return;
            }

            // Run optimization process
            this.runOptimizationProcess();

            // Show results
            this.displayResults();
            
            showMessage(SUCCESS_MESSAGES.RULES_OPTIMIZED, 'success');

        } catch (error) {
            console.error('Optimization error:', error);
            showMessage('Error during optimization process', 'error');
        } finally {
            this.showLoadingState(false);
        }
    }

    /**
     * Parse input text into individual rules
     */
    parseInputRules(inputText) {
        const lines = inputText.split('\n');
        const rules = [];

        lines.forEach((line, index) => {
            const trimmed = line.trim();
            
            // Skip empty lines and comments
            if (!trimmed || trimmed.startsWith('#')) {
                return;
            }

            // Try to parse as Snort rule
            const parsed = parseSnortRule(trimmed);
            if (parsed) {
                rules.push({
                    lineNumber: index + 1,
                    originalText: trimmed,
                    parsed: parsed,
                    issues: []
                });
            } else {
                // Track unparseable lines as issues
                console.warn(`Could not parse line ${index + 1}: ${trimmed}`);
            }
        });

        return rules;
    }

    /**
     * Run the complete optimization process
     */
    runOptimizationProcess() {
        const options = this.getOptimizationOptions();

        // Start with original rules
        this.optimizedRules = [...this.originalRules];

        // Run each optimization step
        if (options.duplicates) {
            this.removeDuplicateRules();
        }

        if (options.sidConflicts) {
            this.resolveSIDConflicts();
        }

        if (options.formatting) {
            this.fixFormatting();
        }

        if (options.fastPattern) {
            this.suggestFastPatterns();
        }

        if (options.performance) {
            this.analyzePerformance();
        }

        // Generate final optimized text
        this.generateOptimizedText();
    }

    /**
     * Get selected optimization options
     */
    getOptimizationOptions() {
        return {
            duplicates: document.getElementById('opt-duplicates')?.checked || false,
            formatting: document.getElementById('opt-formatting')?.checked || false,
            fastPattern: document.getElementById('opt-fast-pattern')?.checked || false,
            sidConflicts: document.getElementById('opt-sid-conflicts')?.checked || false,
            performance: document.getElementById('opt-performance')?.checked || false
        };
    }

    /**
     * Remove duplicate rules
     */
    removeDuplicateRules() {
        const seen = new Map();
        const duplicates = [];

        this.optimizedRules.forEach((rule, index) => {
            // Create signature for duplicate detection
            const signature = this.createRuleSignature(rule.parsed);
            
            if (seen.has(signature)) {
                duplicates.push(index);
                this.analysisResults.duplicatesFound++;
                
                rule.issues.push({
                    type: 'duplicate',
                    message: `Duplicate of line ${seen.get(signature).lineNumber}`,
                    severity: 'warning'
                });
            } else {
                seen.set(signature, rule);
            }
        });

        // Remove duplicates (in reverse order to maintain indices)
        duplicates.reverse().forEach(index => {
            this.optimizedRules.splice(index, 1);
        });
    }

    /**
     * Create rule signature for duplicate detection
     */
    createRuleSignature(parsed) {
        return [
            parsed.action,
            parsed.protocol,
            parsed.sourceIp,
            parsed.sourcePort,
            parsed.direction,
            parsed.destIp,
            parsed.destPort,
            parsed.content.join('|'),
            parsed.hasNocase,
            parsed.hasFlow
        ].join('|');
    }

    /**
     * Resolve SID conflicts
     */
    resolveSIDConflicts() {
        const sidMap = new Map();
        const usedSids = [];

        this.optimizedRules.forEach(rule => {
            const sid = rule.parsed.sid;
            
            if (sidMap.has(sid)) {
                // SID conflict found
                this.analysisResults.sidConflicts++;
                
                // Generate new SID
                const newSid = generateUniqueSID(usedSids);
                rule.parsed.sid = newSid;
                usedSids.push(newSid);
                
                rule.issues.push({
                    type: 'sid_conflict',
                    message: `SID ${sid} was duplicate, changed to ${newSid}`,
                    severity: 'warning'
                });
            } else {
                sidMap.set(sid, rule);
                usedSids.push(sid);
            }
        });
    }

    /**
     * Fix rule formatting
     */
    fixFormatting() {
        this.optimizedRules.forEach(rule => {
            const originalText = rule.originalText;
            const formatted = formatRuleString(originalText);
            
            if (originalText !== formatted) {
                rule.originalText = formatted;
                rule.issues.push({
                    type: 'formatting',
                    message: 'Fixed spacing and formatting',
                    severity: 'info'
                });
                this.analysisResults.totalOptimizations++;
            }
        });
    }

    /**
     * Suggest fast_pattern optimizations
     */
    suggestFastPatterns() {
        this.optimizedRules.forEach(rule => {
            if (rule.parsed.content.length > 0 && !rule.parsed.hasFastPattern) {
                // Find the longest content for fast_pattern suggestion
                const longestContent = rule.parsed.content.reduce((longest, current) => 
                    current.length > longest.length ? current : longest, ''
                );

                if (longestContent.length >= 4) { // Only suggest for content >= 4 chars
                    rule.issues.push({
                        type: 'fast_pattern',
                        message: `Consider adding fast_pattern to content:"${longestContent}"`,
                        severity: 'info'
                    });
                    this.analysisResults.totalOptimizations++;
                }
            }
        });
    }

    /**
     * Analyze performance issues
     */
    analyzePerformance() {
        this.optimizedRules.forEach(rule => {
            const ruleText = rule.originalText;

            // Check against optimization patterns
            OPTIMIZATION_PATTERNS.INEFFICIENT_CONTENT.forEach(pattern => {
                if (pattern.pattern.test(ruleText)) {
                    rule.issues.push({
                        type: 'performance',
                        message: pattern.message,
                        severity: 'warning'
                    });
                    this.analysisResults.performanceIssues++;
                }
            });

            // Check for missing flow
            if (OPTIMIZATION_PATTERNS.MISSING_FLOW.condition(ruleText)) {
                rule.issues.push({
                    type: 'performance',
                    message: OPTIMIZATION_PATTERNS.MISSING_FLOW.message,
                    severity: 'info'
                });
            }

            // Check for invalid SID range
            if (OPTIMIZATION_PATTERNS.INVALID_SID.condition(ruleText)) {
                rule.issues.push({
                    type: 'sid_range',
                    message: OPTIMIZATION_PATTERNS.INVALID_SID.message,
                    severity: 'warning'
                });
            }
        });
    }

    /**
     * Generate optimized rules text
     */
    generateOptimizedText() {
        const optimizedText = this.optimizedRules.map(rule => {
            // Rebuild rule from parsed components if SID was changed
            if (rule.issues.some(issue => issue.type === 'sid_conflict')) {
                return this.rebuildRuleString(rule.parsed);
            }
            return rule.originalText;
        }).join('\n');

        document.getElementById('optimized-output').value = optimizedText;
    }

    /**
     * Rebuild rule string from parsed components
     */
    rebuildRuleString(parsed) {
        const header = `${parsed.action} ${parsed.protocol} ${parsed.sourceIp} ${parsed.sourcePort} ${parsed.direction} ${parsed.destIp} ${parsed.destPort}`;
        
        const options = [];
        options.push(`msg:"${parsed.msg}"`);
        
        parsed.content.forEach(content => {
            options.push(`content:"${content}"`);
        });
        
        if (parsed.hasNocase) options.push('nocase');
        if (parsed.hasFastPattern) options.push('fast_pattern');
        if (parsed.hasFlow) options.push('flow:established');
        if (parsed.classtype) options.push(`classtype:${parsed.classtype}`);
        if (parsed.priority) options.push(`priority:${parsed.priority}`);
        
        options.push(`sid:${parsed.sid}`);
        options.push(`rev:${parsed.rev}`);
        
        return `${header} (${options.join('; ')};)`;
    }

    /**
     * Display optimization results
     */
    displayResults() {
        // Update statistics
        document.getElementById('original-count').textContent = this.originalRules.length;
        document.getElementById('optimized-count').textContent = this.optimizedRules.length;
        document.getElementById('duplicates-found').textContent = this.analysisResults.duplicatesFound;
        
        const totalIssues = this.analysisResults.sidConflicts + 
                          this.analysisResults.performanceIssues + 
                          this.analysisResults.totalOptimizations;
        document.getElementById('issues-found').textContent = totalIssues;

        // Show issues list
        this.displayIssuesList();

        // Show results section
        const resultsSection = document.querySelector('.results-section');
        if (resultsSection) {
            resultsSection.style.display = 'block';
            resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
    }

    /**
     * Display detailed issues list
     */
    displayIssuesList() {
        const issuesList = document.getElementById('issues-list');
        if (!issuesList) return;

        issuesList.innerHTML = '';

        if (this.getAllIssues().length === 0) {
            const noIssuesItem = document.createElement('li');
            noIssuesItem.innerHTML = '<i class="fas fa-check-circle issue-info"></i> No issues found - rules are already optimized!';
            issuesList.appendChild(noIssuesItem);
            return;
        }

        // Group issues by type
        const issueGroups = this.groupIssuesByType();

        Object.entries(issueGroups).forEach(([type, issues]) => {
            const groupHeader = document.createElement('li');
            groupHeader.innerHTML = `<strong>${this.getIssueTypeLabel(type)} (${issues.length})</strong>`;
            groupHeader.style.fontWeight = 'bold';
            groupHeader.style.marginTop = '1rem';
            issuesList.appendChild(groupHeader);

            issues.forEach(issue => {
                const issueItem = document.createElement('li');
                const iconClass = this.getIssueIcon(issue.severity);
                issueItem.innerHTML = `<i class="${iconClass}"></i> Line ${issue.lineNumber}: ${issue.message}`;
                issueItem.style.marginLeft = '1rem';
                issuesList.appendChild(issueItem);
            });
        });
    }

    /**
     * Get all issues from all rules
     */
    getAllIssues() {
        const allIssues = [];
        this.optimizedRules.forEach((rule, index) => {
            rule.issues.forEach(issue => {
                allIssues.push({
                    ...issue,
                    lineNumber: rule.lineNumber,
                    ruleIndex: index
                });
            });
        });
        return allIssues;
    }

    /**
     * Group issues by type
     */
    groupIssuesByType() {
        const issues = this.getAllIssues();
        const groups = {};

        issues.forEach(issue => {
            if (!groups[issue.type]) {
                groups[issue.type] = [];
            }
            groups[issue.type].push(issue);
        });

        return groups;
    }

    /**
     * Get label for issue type
     */
    getIssueTypeLabel(type) {
        const labels = {
            duplicate: 'Duplicate Rules',
            sid_conflict: 'SID Conflicts',
            formatting: 'Formatting Issues',
            fast_pattern: 'Fast Pattern Suggestions',
            performance: 'Performance Issues',
            sid_range: 'SID Range Issues'
        };
        return labels[type] || type;
    }

    /**
     * Get icon class for issue severity
     */
    getIssueIcon(severity) {
        const icons = {
            error: 'fas fa-exclamation-circle issue-error',
            warning: 'fas fa-exclamation-triangle issue-warning',
            info: 'fas fa-info-circle issue-info'
        };
        return icons[severity] || icons.info;
    }

    /**
     * Copy optimized rules to clipboard
     */
    async copyOptimizedRules() {
        const optimizedText = document.getElementById('optimized-output').value;
        
        if (!optimizedText.trim()) {
            showMessage('No optimized rules to copy', 'error');
            return;
        }

        const success = await copyToClipboard(optimizedText);
        if (success) {
            showMessage(SUCCESS_MESSAGES.RULES_COPIED, 'success');
        } else {
            showMessage('Failed to copy rules to clipboard', 'error');
        }
    }

    /**
     * Download optimized rules as file
     */
    downloadOptimizedRules() {
        const optimizedText = document.getElementById('optimized-output').value;
        
        if (!optimizedText.trim()) {
            showMessage('No optimized rules to download', 'error');
            return;
        }

        const timestamp = generateTimestamp();
        const filename = `snort_rules_optimized_${timestamp}.rules`;
        
        // Create header with optimization summary
        const header = [
            '# Snort Rules - Optimized by Rule Optimizer',
            `# Generated on: ${new Date().toLocaleString()}`,
            `# Original rules: ${this.originalRules.length}`,
            `# Optimized rules: ${this.optimizedRules.length}`,
            `# Duplicates removed: ${this.analysisResults.duplicatesFound}`,
            `# SID conflicts resolved: ${this.analysisResults.sidConflicts}`,
            `# Performance issues found: ${this.analysisResults.performanceIssues}`,
            '',
            ''
        ].join('\n');
        
        const content = header + optimizedText;
        
        downloadAsFile(content, filename, 'text/plain');
        showMessage(SUCCESS_MESSAGES.FILE_DOWNLOADED, 'success');
    }

    /**
     * Show/hide loading state
     */
    showLoadingState(loading) {
        const optimizeBtn = document.getElementById('optimize-btn');
        if (!optimizeBtn) return;

        if (loading) {
            optimizeBtn.disabled = true;
            optimizeBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Optimizing...';
        } else {
            optimizeBtn.disabled = false;
            optimizeBtn.innerHTML = '<i class="fas fa-magic"></i> Optimize Rules';
        }
    }

    /**
     * Reset analysis results
     */
    resetAnalysisResults() {
        this.analysisResults = {
            duplicatesFound: 0,
            sidConflicts: 0,
            performanceIssues: 0,
            totalOptimizations: 0
        };

        // Hide results section
        const resultsSection = document.querySelector('.results-section');
        if (resultsSection) {
            resultsSection.style.display = 'none';
        }
    }
}

// Initialize rule optimizer when DOM is loaded
let ruleOptimizer;

document.addEventListener('DOMContentLoaded', () => {
    ruleOptimizer = new RuleOptimizer();
});

// Export for use in other modules
if (typeof module !== 'undefined' && module.exports) {
    module.exports = RuleOptimizer;
}

console.log('Snort Rule Optimizer Module Loaded');

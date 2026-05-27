// ==================================================
// SNORT RULE BUILDER - MAIN APPLICATION CONTROLLER
// Coordinates all modules and handles app-wide functionality
// ==================================================

/**
 * Main Application Class - Orchestrates the entire application
 */
class SnortRuleApp {
    constructor() {
        this.currentTab = 'builder';
        this.templates = [];
        this.init();
    }

    /**
     * Initialize the application
     */
    async init() {
        this.bindGlobalEvents();
        await this.loadTemplates();
        this.initializeTabs();
        this.setupKeyboardShortcuts();
        this.showWelcomeMessage();
    }

    /**
     * Bind global event listeners
     */
    bindGlobalEvents() {
        // Tab switching
        document.querySelectorAll('.tab-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                this.switchTab(e.target.dataset.tab);
            });
        });

        // Template category filtering
        document.querySelectorAll('.category-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                this.filterTemplates(e.target.dataset.category);
            });
        });

        // Global error handling
        window.addEventListener('error', (e) => {
            console.error('Global error:', e.error);
            showMessage('An unexpected error occurred. Please refresh the page.', 'error');
        });

        // Handle unhandled promise rejections
        window.addEventListener('unhandledrejection', (e) => {
            console.error('Unhandled promise rejection:', e.reason);
            showMessage('An error occurred during processing.', 'error');
        });
    }

    /**
     * Load rule templates from JSON file
     */
    async loadTemplates() {
        try {
            const response = await fetch('data/templates.json');
            if (!response.ok) {
                throw new Error(`HTTP error! status: ${response.status}`);
            }
            
            const data = await response.json();
            this.templates = data.templates || [];
            
            this.renderTemplates();
            console.log(`Loaded ${this.templates.length} rule templates`);
            
        } catch (error) {
            console.error('Error loading templates:', error);
            showMessage('Could not load rule templates. Some features may be limited.', 'warning');
            
            // Fallback: create basic templates programmatically
            this.createFallbackTemplates();
        }
    }

    /**
     * Create fallback templates if JSON loading fails
     */
    createFallbackTemplates() {
        this.templates = [
            {
                id: 'basic_alert',
                name: 'Basic Alert Rule',
                description: 'Simple alert rule template',
                category: 'web',
                severity: 'medium',
                rule: 'alert tcp any any -> $HOME_NET 80 (msg:"HTTP traffic detected"; sid:XXXX; rev:1;)',
                tags: ['basic', 'http', 'web']
            },
            {
                id: 'icmp_detection',
                name: 'ICMP Detection',
                description: 'Detect ICMP ping traffic',
                category: 'network',
                severity: 'low',
                rule: 'alert icmp any any -> $HOME_NET any (msg:"ICMP ping detected"; sid:XXXX; rev:1;)',
                tags: ['icmp', 'ping', 'network']
            }
        ];
        
        this.renderTemplates();
    }

    /**
     * Initialize tab functionality
     */
    initializeTabs() {
        // Set initial active tab
        this.switchTab('builder');
        
        // Add smooth transitions
        document.querySelectorAll('.tab-pane').forEach(pane => {
            pane.style.transition = 'opacity 0.3s ease-in-out';
        });
    }

    /**
     * Switch between application tabs
     */
    switchTab(tabName) {
        if (this.currentTab === tabName) return;

        // Update tab buttons
        document.querySelectorAll('.tab-btn').forEach(btn => {
            btn.classList.remove('active');
        });
        document.querySelector(`[data-tab="${tabName}"]`).classList.add('active');

        // Update tab content
        document.querySelectorAll('.tab-pane').forEach(pane => {
            pane.classList.remove('active');
        });
        document.getElementById(tabName).classList.add('active');

        this.currentTab = tabName;

        // Tab-specific initialization
        this.onTabSwitch(tabName);
    }

    /**
     * Handle tab switch events
     */
    onTabSwitch(tabName) {
        switch(tabName) {
            case 'builder':
                // Focus on first form field
                const firstInput = document.querySelector('#builder input, #builder select');
                if (firstInput) {
                    setTimeout(() => firstInput.focus(), 100);
                }
                break;
                
            case 'optimizer':
                // Clear any previous results
                const resultsSection = document.querySelector('.results-section');
                if (resultsSection) {
                    resultsSection.style.display = 'none';
                }
                break;
                
            case 'templates':
                // Ensure templates are filtered correctly
                this.filterTemplates('all');
                break;
        }
    }

    /**
     * Render templates in the templates tab
     */
    renderTemplates() {
        const templatesGrid = document.getElementById('templates-grid');
        if (!templatesGrid) return;

        templatesGrid.innerHTML = '';

        if (this.templates.length === 0) {
            templatesGrid.innerHTML = `
                <div class="no-templates">
                    <i class="fas fa-exclamation-triangle"></i>
                    <p>No templates available. Please check your internet connection.</p>
                </div>
            `;
            return;
        }

        this.templates.forEach(template => {
            const templateCard = this.createTemplateCard(template);
            templatesGrid.appendChild(templateCard);
        });
    }

    /**
     * Create a template card element
     */
    createTemplateCard(template) {
        const card = document.createElement('div');
        card.className = 'template-card fade-in';
        card.dataset.category = template.category;
        card.dataset.severity = template.severity;

        const severityIcon = this.getSeverityIcon(template.severity);
        const categoryIcon = this.getCategoryIcon(template.category);

        card.innerHTML = `
            <h4>
                <i class="${categoryIcon}"></i>
                ${sanitizeHTML(template.name)}
                <span class="severity-badge severity-${template.severity}">
                    <i class="${severityIcon}"></i>
                    ${template.severity}
                </span>
            </h4>
            <p>${sanitizeHTML(template.description)}</p>
            <div class="template-rule">${sanitizeHTML(template.rule)}</div>
            <div class="template-tags">
                ${template.tags.map(tag => `<span class="tag">${sanitizeHTML(tag)}</span>`).join('')}
            </div>
            <div class="template-actions">
                <button class="btn btn-primary btn-sm" onclick="app.useTemplate('${template.id}')">
                    <i class="fas fa-plus"></i> Use Template
                </button>
                <button class="btn btn-secondary btn-sm" onclick="app.copyTemplate('${template.id}')">
                    <i class="fas fa-copy"></i> Copy Rule
                </button>
            </div>
        `;

        return card;
    }

    /**
     * Get icon for severity level
     */
    getSeverityIcon(severity) {
        const icons = {
            high: 'fas fa-exclamation-triangle',
            medium: 'fas fa-exclamation-circle',
            low: 'fas fa-info-circle'
        };
        return icons[severity] || icons.medium;
    }

    /**
     * Get icon for template category
     */
    getCategoryIcon(category) {
        const icons = {
            web: 'fas fa-globe',
            network: 'fas fa-network-wired',
            malware: 'fas fa-virus',
            recon: 'fas fa-search',
            dos: 'fas fa-bomb'
        };
        return icons[category] || 'fas fa-shield-alt';
    }

    /**
     * Filter templates by category
     */
    filterTemplates(category) {
        // Update active category button
        document.querySelectorAll('.category-btn').forEach(btn => {
            btn.classList.remove('active');
        });
        document.querySelector(`[data-category="${category}"]`).classList.add('active');

        // Filter template cards
        const templateCards = document.querySelectorAll('.template-card');
        templateCards.forEach(card => {
            if (category === 'all' || card.dataset.category === category) {
                card.style.display = 'block';
                card.classList.add('fade-in');
            } else {
                card.style.display = 'none';
                card.classList.remove('fade-in');
            }
        });

        // Update results count
        const visibleCards = document.querySelectorAll('.template-card[style*="block"], .template-card:not([style*="none"])').length;
        const totalCards = this.templates.length;
        
        // Show filter results message
        if (category !== 'all') {
            showMessage(`Showing ${visibleCards} of ${totalCards} templates for "${category}" category`, 'info', 2000);
        }
    }

    /**
     * Use a template in the rule builder
     */
    useTemplate(templateId) {
        const template = this.templates.find(t => t.id === templateId);
        if (!template) {
            showMessage('Template not found', 'error');
            return;
        }

        // Switch to builder tab
        this.switchTab('builder');

        // Wait for tab switch animation, then load template
        setTimeout(() => {
            if (window.ruleBuilder) {
                const ruleText = template.rule.replace('XXXX', generateUniqueSID());
                ruleBuilder.loadTemplate(ruleText);
            } else {
                showMessage('Rule builder not initialized', 'error');
            }
        }, 300);
    }

    /**
     * Copy template rule to clipboard
     */
    async copyTemplate(templateId) {
        const template = this.templates.find(t => t.id === templateId);
        if (!template) {
            showMessage('Template not found', 'error');
            return;
        }

        const ruleText = template.rule.replace('XXXX', generateUniqueSID());
        const success = await copyToClipboard(ruleText);
        
        if (success) {
            showMessage(`Template "${template.name}" copied to clipboard!`, 'success');
        } else {
            showMessage('Failed to copy template to clipboard', 'error');
        }
    }

    /**
     * Setup keyboard shortcuts
     */
    setupKeyboardShortcuts() {
        document.addEventListener('keydown', (e) => {
            // Ctrl/Cmd + number keys for tab switching
            if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey) {
                switch(e.key) {
                    case '1':
                        e.preventDefault();
                        this.switchTab('builder');
                        break;
                    case '2':
                        e.preventDefault();
                        this.switchTab('optimizer');
                        break;
                    case '3':
                        e.preventDefault();
                        this.switchTab('templates');
                        break;
                }
            }

            // Escape key to close messages
            if (e.key === 'Escape') {
                const messages = document.querySelectorAll('.message');
                messages.forEach(msg => msg.remove());
            }
        });
    }

    /**
     * Show welcome message on first load
     */
    showWelcomeMessage() {
        // Check if user has visited before
        const hasVisited = localStorage.getItem('snort-builder-visited');
        
        if (!hasVisited) {
            setTimeout(() => {
                showMessage('Welcome to Snort Rule Builder! Use Ctrl+1, Ctrl+2, Ctrl+3 to switch tabs quickly.', 'info', 5000);
                localStorage.setItem('snort-builder-visited', 'true');
            }, 1000);
        }
    }

    /**
     * Get application statistics
     */
    getStats() {
        return {
            templatesLoaded: this.templates.length,
            currentTab: this.currentTab,
            version: '1.0.0'
        };
    }

    /**
     * Export application data (for backup/sharing)
     */
    exportData() {
        const data = {
            version: '1.0.0',
            timestamp: new Date().toISOString(),
            templates: this.templates,
            currentTab: this.currentTab
        };

        const jsonString = JSON.stringify(data, null, 2);
        downloadAsFile(jsonString, `snort-rule-builder-export-${generateTimestamp()}.json`, 'application/json');
        showMessage('Application data exported successfully!', 'success');
    }
}

// CSS for additional styling that wasn't in the main CSS
const additionalCSS = `
    .severity-badge {
        float: right;
        padding: 0.25rem 0.5rem;
        border-radius: 12px;
        font-size: 0.75rem;
        font-weight: bold;
        text-transform: uppercase;
    }

    .severity-high {
        background: #dc3545;
        color: white;
    }

    .severity-medium {
        background: #ffc107;
        color: #212529;
    }

    .severity-low {
        background: #28a745;
        color: white;
    }

    .template-tags {
        margin: 1rem 0;
    }

    .tag {
        display: inline-block;
        background: #e9ecef;
        color: #495057;
        padding: 0.25rem 0.5rem;
        border-radius: 12px;
        font-size: 0.75rem;
        margin: 0.125rem;
    }

    .no-templates {
        text-align: center;
        padding: 3rem;
        color: #6c757d;
        grid-column: 1 / -1;
    }

    .no-templates i {
        font-size: 3rem;
        margin-bottom: 1rem;
        display: block;
    }

    /* Loading animation */
    .loading {
        opacity: 0.6;
        pointer-events: none;
    }

    /* Smooth animations */
    .template-card {
        transition: all 0.3s ease;
    }

    .template-card:hover {
        transform: translateY(-2px);
        box-shadow: 0 8px 25px rgba(0,0,0,0.15);
    }
`;

// Inject additional CSS
const styleSheet = document.createElement('style');
styleSheet.textContent = additionalCSS;
document.head.appendChild(styleSheet);

// Initialize the main application
let app;

document.addEventListener('DOMContentLoaded', () => {
    app = new SnortRuleApp();
    console.log('Snort Rule Builder Application Initialized');
});

// Export for global access
if (typeof module !== 'undefined' && module.exports) {
    module.exports = SnortRuleApp;
}

console.log('Snort Rule Builder Main Application Loaded');

/**
 * SecureVault - Password Manager
 * A complete, production-quality password manager application
 * using vanilla JavaScript (ES6+)
 * 
 * @author SecureVault Team
 * @version 1.0.0
 */

'use strict';

// ============================================================
// CONSTANTS
// ============================================================

const STORAGE_KEYS = {
    USERS: 'securevault_users',
    CURRENT_USER: 'securevault_current_user'
};

const PASSWORD_CHARS = {
    uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lowercase: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()_+-=[]{}|;:,.<>?'
};

const STRENGTH_LEVELS = {
    VERY_WEAK: { label: 'Very Weak', class: 'very-weak', minScore: 0 },
    WEAK: { label: 'Weak', class: 'weak', minScore: 2 },
    FAIR: { label: 'Fair', class: 'fair', minScore: 3 },
    STRONG: { label: 'Strong', class: 'strong', minScore: 4 },
    EXCELLENT: { label: 'Excellent', class: 'excellent', minScore: 5 }
};

// ============================================================
// UTILITY FUNCTIONS
// ============================================================

/**
 * Simple hash function for password storage
 * Note: In production, use proper cryptographic hashing like bcrypt
 * @param {string} str - String to hash
 * @returns {string} Hashed string
 */
function simpleHash(str) {
    let hash = 0;
    for (let i = 0; i < str.length; i++) {
        const char = str.charCodeAt(i);
        hash = ((hash << 5) - hash) + char;
        hash = hash & hash;
    }
    // Convert to positive hex string
    return Math.abs(hash).toString(16).padStart(8, '0');
}

/**
 * Generate cryptographically secure random integer
 * @param {number} max - Maximum value (exclusive)
 * @returns {number} Random integer between 0 and max-1
 */
function getSecureRandomInt(max) {
    const randomBuffer = new Uint32Array(1);
    window.crypto.getRandomValues(randomBuffer);
    return randomBuffer[0] % max;
}

/**
 * Fisher-Yates shuffle algorithm
 * @param {Array} array - Array to shuffle
 * @returns {Array} Shuffled array
 */
function shuffleArray(array) {
    const shuffled = [...array];
    for (let i = shuffled.length - 1; i > 0; i--) {
        const j = getSecureRandomInt(i + 1);
        [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
    }
    return shuffled;
}

/**
 * Format date for display
 * @param {string} dateString - ISO date string
 * @returns {string} Formatted date
 */
function formatDate(dateString) {
    const date = new Date(dateString);
    const options = {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
    };
    return date.toLocaleDateString('en-US', options);
}

// ============================================================
// USER MANAGER CLASS
// ============================================================

/**
 * Manages user authentication and data
 */
class UserManager {
    constructor() {
        this.users = this.loadUsers();
    }

    /**
     * Load users from localStorage
     * @returns {Object} Users object
     */
    loadUsers() {
        const data = localStorage.getItem(STORAGE_KEYS.USERS);
        return data ? JSON.parse(data) : {};
    }

    /**
     * Save users to localStorage
     */
    saveUsers() {
        localStorage.setItem(STORAGE_KEYS.USERS, JSON.stringify(this.users));
    }

    /**
     * Register a new user
     * @param {string} username - Username
     * @param {string} password - Password
     * @returns {Object} Result object with success status and message
     */
    register(username, password) {
        // Validation
        if (username.length < 3) {
            return { success: false, message: 'Username must be at least 3 characters' };
        }
        if (password.length < 6) {
            return { success: false, message: 'Password must be at least 6 characters' };
        }
        if (this.users[username.toLowerCase()]) {
            return { success: false, message: 'Username already exists' };
        }

        // Create user
        this.users[username.toLowerCase()] = {
            username: username,
            passwordHash: simpleHash(password),
            passwordHistory: [],
            createdAt: new Date().toISOString()
        };

        this.saveUsers();
        return { success: true, message: 'Registration successful!' };
    }

    /**
     * Login a user
     * @param {string} username - Username
     * @param {string} password - Password
     * @returns {Object} Result object with success status and message
     */
    login(username, password) {
        const user = this.users[username.toLowerCase()];
        
        if (!user) {
            return { success: false, message: 'Invalid username or password' };
        }

        if (user.passwordHash !== simpleHash(password)) {
            return { success: false, message: 'Invalid username or password' };
        }

        // Set session
        sessionStorage.setItem(STORAGE_KEYS.CURRENT_USER, username.toLowerCase());
        return { success: true, message: 'Login successful!' };
    }

    /**
     * Logout current user
     */
    logout() {
        sessionStorage.removeItem(STORAGE_KEYS.CURRENT_USER);
    }

    /**
     * Get current logged-in user
     * @returns {Object|null} User object or null
     */
    getCurrentUser() {
        const username = sessionStorage.getItem(STORAGE_KEYS.CURRENT_USER);
        return username ? this.users[username] : null;
    }

    /**
     * Check if user is logged in
     * @returns {boolean} True if logged in
     */
    isLoggedIn() {
        return !!sessionStorage.getItem(STORAGE_KEYS.CURRENT_USER);
    }

    /**
     * Add password to user's history
     * @param {string} password - Generated password
     */
    addToHistory(password) {
        const user = this.getCurrentUser();
        if (user) {
            user.passwordHistory.unshift({
                password: password,
                date: new Date().toISOString()
            });
            this.saveUsers();
        }
    }

    /**
     * Clear user's password history
     */
    clearHistory() {
        const user = this.getCurrentUser();
        if (user) {
            user.passwordHistory = [];
            this.saveUsers();
        }
    }

    /**
     * Get user's password history
     * @returns {Array} Password history array
     */
    getHistory() {
        const user = this.getCurrentUser();
        return user ? user.passwordHistory : [];
    }
}

// ============================================================
// PASSWORD GENERATOR CLASS
// ============================================================

/**
 * Generates cryptographically secure passwords
 */
class PasswordGenerator {
    /**
     * Generate a secure password
     * @param {Object} options - Generation options
     * @returns {string|null} Generated password or null if no options selected
     */
    generate(options) {
        const { length, uppercase, lowercase, numbers, symbols } = options;
        
        // Build character pool
        let charPool = '';
        const requiredChars = [];

        if (uppercase) {
            charPool += PASSWORD_CHARS.uppercase;
            requiredChars.push(this.getRandomChar(PASSWORD_CHARS.uppercase));
        }
        if (lowercase) {
            charPool += PASSWORD_CHARS.lowercase;
            requiredChars.push(this.getRandomChar(PASSWORD_CHARS.lowercase));
        }
        if (numbers) {
            charPool += PASSWORD_CHARS.numbers;
            requiredChars.push(this.getRandomChar(PASSWORD_CHARS.numbers));
        }
        if (symbols) {
            charPool += PASSWORD_CHARS.symbols;
            requiredChars.push(this.getRandomChar(PASSWORD_CHARS.symbols));
        }

        // Ensure at least one category is selected
        if (charPool.length === 0) {
            return null;
        }

        // Generate remaining characters
        const remainingLength = length - requiredChars.length;
        const passwordChars = [...requiredChars];

        for (let i = 0; i < remainingLength; i++) {
            passwordChars.push(this.getRandomChar(charPool));
        }

        // Shuffle using Fisher-Yates
        const shuffled = shuffleArray(passwordChars);
        return shuffled.join('');
    }

    /**
     * Get a random character from a string
     * @param {string} str - String to pick from
     * @returns {string} Random character
     */
    getRandomChar(str) {
        return str[getSecureRandomInt(str.length)];
    }
}

// ============================================================
// PASSWORD STRENGTH METER CLASS
// ============================================================

/**
 * Evaluates password strength
 */
class StrengthMeter {
    /**
     * Calculate password strength
     * @param {string} password - Password to evaluate
     * @returns {Object} Strength object with score and level info
     */
    evaluate(password) {
        if (!password) {
            return { score: 0, level: STRENGTH_LEVELS.VERY_WEAK };
        }

        let score = 0;

        // Length checks
        if (password.length >= 8) score++;
        if (password.length >= 12) score++;
        if (password.length >= 20) score++;

        // Character type checks
        if (/[A-Z]/.test(password)) score++;
        if (/[a-z]/.test(password)) score++;
        if (/[0-9]/.test(password)) score++;
        if (/[^A-Za-z0-9]/.test(password)) score++;

        // Determine level
        let level;
        if (score >= STRENGTH_LEVELS.EXCELLENT.minScore) {
            level = STRENGTH_LEVELS.EXCELLENT;
        } else if (score >= STRENGTH_LEVELS.STRONG.minScore) {
            level = STRENGTH_LEVELS.STRONG;
        } else if (score >= STRENGTH_LEVELS.FAIR.minScore) {
            level = STRENGTH_LEVELS.FAIR;
        } else if (score >= STRENGTH_LEVELS.WEAK.minScore) {
            level = STRENGTH_LEVELS.WEAK;
        } else {
            level = STRENGTH_LEVELS.VERY_WEAK;
        }

        return { score, level };
    }

    /**
     * Update strength meter UI
     * @param {string} password - Password to evaluate
     * @param {HTMLElement} fillElement - Strength bar fill element
     * @param {HTMLElement} textElement - Strength text element
     */
    updateUI(password, fillElement, textElement) {
        const { level } = this.evaluate(password);

        // Remove all classes
        fillElement.className = 'strength-fill';
        textElement.className = 'strength-text';

        if (password) {
            fillElement.classList.add(level.class);
            textElement.classList.add(level.class);
            textElement.textContent = level.label;
        } else {
            textElement.textContent = 'Generate a password';
        }
    }
}

// ============================================================
// CLIPBOARD MANAGER CLASS
// ============================================================

/**
 * Handles clipboard operations
 */
class ClipboardManager {
    /**
     * Copy text to clipboard
     * @param {string} text - Text to copy
     * @returns {Promise<boolean>} Success status
     */
    async copy(text) {
        try {
            await navigator.clipboard.writeText(text);
            return true;
        } catch (err) {
            // Fallback for older browsers
            return this.fallbackCopy(text);
        }
    }

    /**
     * Fallback copy method using textarea
     * @param {string} text - Text to copy
     * @returns {boolean} Success status
     */
    fallbackCopy(text) {
        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.style.position = 'fixed';
        textarea.style.opacity = '0';
        document.body.appendChild(textarea);
        textarea.select();
        
        try {
            document.execCommand('copy');
            document.body.removeChild(textarea);
            return true;
        } catch (err) {
            document.body.removeChild(textarea);
            return false;
        }
    }
}

// ============================================================
// TOAST NOTIFICATION CLASS
// ============================================================

/**
 * Displays toast notifications
 */
class ToastManager {
    constructor() {
        this.container = document.getElementById('toast-container');
    }

    /**
     * Show a toast notification
     * @param {string} message - Toast message
     * @param {string} type - Toast type ('success' or 'error')
     * @param {number} duration - Duration in milliseconds
     */
    show(message, type = 'success', duration = 3000) {
        const toast = document.createElement('div');
        toast.className = `toast toast-${type}`;
        
        const icon = type === 'success'
            ? '<svg viewBox="0 0 24 24" fill="none"><path d="M9 16.17L4.83 12L3.41 13.41L9 19L21 7L19.59 5.59L9 16.17Z" fill="currentColor"/></svg>'
            : '<svg viewBox="0 0 24 24" fill="none"><path d="M12 2C6.48 2 2 6.48 2 12C2 17.52 6.48 22 12 22C17.52 22 22 17.52 22 12C22 6.48 17.52 2 12 2ZM13 17H11V15H13V17ZM13 13H11V7H13V13Z" fill="currentColor"/></svg>';
        
        toast.innerHTML = `${icon}<span>${message}</span>`;
        this.container.appendChild(toast);

        // Remove toast after duration
        setTimeout(() => {
            toast.classList.add('toast-out');
            setTimeout(() => toast.remove(), 300);
        }, duration);
    }

    /**
     * Show success toast
     * @param {string} message - Toast message
     */
    success(message) {
        this.show(message, 'success');
    }

    /**
     * Show error toast
     * @param {string} message - Toast message
     */
    error(message) {
        this.show(message, 'error');
    }
}

// ============================================================
// UI CONTROLLER CLASS
// ============================================================

/**
 * Main UI controller for the application
 */
class UIController {
    constructor() {
        // Initialize managers
        this.userManager = new UserManager();
        this.passwordGenerator = new PasswordGenerator();
        this.strengthMeter = new StrengthMeter();
        this.clipboardManager = new ClipboardManager();
        this.toastManager = new ToastManager();

        // Cache DOM elements
        this.cacheElements();
        
        // Bind event handlers
        this.bindEvents();

        // Initialize UI
        this.init();
    }

    /**
     * Cache frequently used DOM elements
     */
    cacheElements() {
        // Screens
        this.screens = {
            login: document.getElementById('login-screen'),
            register: document.getElementById('register-screen'),
            dashboard: document.getElementById('dashboard-screen')
        };

        // Auth Forms
        this.loginForm = document.getElementById('login-form');
        this.registerForm = document.getElementById('register-form');
        this.loginError = document.getElementById('login-error');
        this.registerError = document.getElementById('register-error');

        // Navigation buttons
        this.showRegisterBtn = document.getElementById('show-register');
        this.showLoginBtn = document.getElementById('show-login');
        this.logoutBtn = document.getElementById('logout-btn');

        // Dashboard elements
        this.currentUserDisplay = document.getElementById('current-user');
        this.generatedPasswordInput = document.getElementById('generated-password');
        this.copyPasswordBtn = document.getElementById('copy-password');
        this.toggleGeneratedBtn = document.getElementById('toggle-generated');
        this.generateBtn = document.getElementById('generate-btn');

        // Strength meter elements
        this.strengthFill = document.getElementById('strength-fill');
        this.strengthText = document.getElementById('strength-text');
        this.registerStrengthFill = document.getElementById('register-strength-fill');
        this.registerStrengthText = document.getElementById('register-strength-text');

        // Generator options
        this.passwordLengthSlider = document.getElementById('password-length');
        this.lengthValueDisplay = document.getElementById('length-value');
        this.includeUppercase = document.getElementById('include-uppercase');
        this.includeLowercase = document.getElementById('include-lowercase');
        this.includeNumbers = document.getElementById('include-numbers');
        this.includeSymbols = document.getElementById('include-symbols');

        // History elements
        this.historyList = document.getElementById('history-list');
        this.emptyHistory = document.getElementById('empty-history');
        this.clearHistoryBtn = document.getElementById('clear-history');

        // Password toggle buttons
        this.togglePasswordBtns = document.querySelectorAll('.toggle-password');
    }

    /**
     * Bind all event handlers
     */
    bindEvents() {
        // Navigation
        this.showRegisterBtn.addEventListener('click', () => this.showScreen('register'));
        this.showLoginBtn.addEventListener('click', () => this.showScreen('login'));
        this.logoutBtn.addEventListener('click', () => this.handleLogout());

        // Auth forms
        this.loginForm.addEventListener('submit', (e) => this.handleLogin(e));
        this.registerForm.addEventListener('submit', (e) => this.handleRegister(e));

        // Password generator
        this.generateBtn.addEventListener('click', () => this.generatePassword());
        this.copyPasswordBtn.addEventListener('click', () => this.copyPassword());
        this.toggleGeneratedBtn.addEventListener('click', () => this.togglePasswordVisibility(this.generatedPasswordInput, this.toggleGeneratedBtn));

        // Length slider
        this.passwordLengthSlider.addEventListener('input', (e) => {
            this.lengthValueDisplay.textContent = e.target.value;
        });

        // History
        this.clearHistoryBtn.addEventListener('click', () => this.clearHistory());

        // Password visibility toggles
        this.togglePasswordBtns.forEach(btn => {
            btn.addEventListener('click', () => {
                const targetId = btn.dataset.target;
                const input = document.getElementById(targetId);
                this.togglePasswordVisibility(input, btn);
            });
        });

        // Registration password strength
        const registerPasswordInput = document.getElementById('register-password');
        registerPasswordInput.addEventListener('input', (e) => {
            this.strengthMeter.updateUI(
                e.target.value,
                this.registerStrengthFill,
                this.registerStrengthText
            );
        });
    }

    /**
     * Initialize the application
     */
    init() {
        // Check if user is already logged in
        if (this.userManager.isLoggedIn()) {
            this.showScreen('dashboard');
            this.updateDashboard();
        } else {
            this.showScreen('login');
        }
    }

    /**
     * Show a specific screen
     * @param {string} screenName - Name of the screen to show
     */
    showScreen(screenName) {
        // Hide all screens
        Object.values(this.screens).forEach(screen => {
            screen.classList.remove('active');
        });

        // Show target screen
        this.screens[screenName].classList.add('active');

        // Clear errors
        this.loginError.textContent = '';
        this.registerError.textContent = '';

        // Clear form fields
        if (screenName === 'login') {
            this.loginForm.reset();
        } else if (screenName === 'register') {
            this.registerForm.reset();
            this.registerStrengthFill.className = 'strength-fill';
            this.registerStrengthText.className = 'strength-text';
            this.registerStrengthText.textContent = 'Password Strength';
        }
    }

    /**
     * Handle login form submission
     * @param {Event} e - Form submit event
     */
    handleLogin(e) {
        e.preventDefault();

        const username = document.getElementById('login-username').value.trim();
        const password = document.getElementById('login-password').value;

        if (!username || !password) {
            this.loginError.textContent = 'Please fill in all fields';
            return;
        }

        const result = this.userManager.login(username, password);

        if (result.success) {
            this.toastManager.success('Welcome back!');
            this.showScreen('dashboard');
            this.updateDashboard();
        } else {
            this.loginError.textContent = result.message;
        }
    }

    /**
     * Handle registration form submission
     * @param {Event} e - Form submit event
     */
    handleRegister(e) {
        e.preventDefault();

        const username = document.getElementById('register-username').value.trim();
        const password = document.getElementById('register-password').value;
        const confirm = document.getElementById('register-confirm').value;

        if (!username || !password || !confirm) {
            this.registerError.textContent = 'Please fill in all fields';
            return;
        }

        if (password !== confirm) {
            this.registerError.textContent = 'Passwords do not match';
            return;
        }

        const result = this.userManager.register(username, password);

        if (result.success) {
            this.toastManager.success('Account created successfully!');
            this.showScreen('login');
        } else {
            this.registerError.textContent = result.message;
        }
    }

    /**
     * Handle logout
     */
    handleLogout() {
        this.userManager.logout();
        this.generatedPasswordInput.value = '';
        this.copyPasswordBtn.disabled = true;
        this.strengthFill.className = 'strength-fill';
        this.strengthText.className = 'strength-text';
        this.strengthText.textContent = 'Generate a password';
        this.showScreen('login');
        this.toastManager.success('Logged out successfully');
    }

    /**
     * Update dashboard with user data
     */
    updateDashboard() {
        const user = this.userManager.getCurrentUser();
        if (user) {
            this.currentUserDisplay.textContent = user.username;
            this.renderHistory();
        }
    }

    /**
     * Generate a new password
     */
    generatePassword() {
        const options = {
            length: parseInt(this.passwordLengthSlider.value),
            uppercase: this.includeUppercase.checked,
            lowercase: this.includeLowercase.checked,
            numbers: this.includeNumbers.checked,
            symbols: this.includeSymbols.checked
        };

        // Check if at least one option is selected
        if (!options.uppercase && !options.lowercase && !options.numbers && !options.symbols) {
            this.toastManager.error('Please select at least one character type');
            return;
        }

        const password = this.passwordGenerator.generate(options);

        if (password) {
            this.generatedPasswordInput.value = password;
            this.generatedPasswordInput.type = 'text';
            this.copyPasswordBtn.disabled = false;
            
            // Update toggle button icons
            this.toggleGeneratedBtn.querySelector('.eye-open').classList.remove('hidden');
            this.toggleGeneratedBtn.querySelector('.eye-closed').classList.add('hidden');

            // Update strength meter
            this.strengthMeter.updateUI(password, this.strengthFill, this.strengthText);

            // Save to history
            this.userManager.addToHistory(password);
            this.renderHistory();

            this.toastManager.success('Password generated!');
        }
    }

    /**
     * Copy password to clipboard
     */
    async copyPassword() {
        const password = this.generatedPasswordInput.value;
        
        if (!password) {
            this.toastManager.error('No password to copy');
            return;
        }

        const success = await this.clipboardManager.copy(password);
        
        if (success) {
            this.toastManager.success('Password copied to clipboard!');
        } else {
            this.toastManager.error('Failed to copy password');
        }
    }

    /**
     * Toggle password visibility
     * @param {HTMLInputElement} input - Password input element
     * @param {HTMLButtonElement} button - Toggle button element
     */
    togglePasswordVisibility(input, button) {
        const isPassword = input.type === 'password';
        input.type = isPassword ? 'text' : 'password';

        const eyeOpen = button.querySelector('.eye-open');
        const eyeClosed = button.querySelector('.eye-closed');

        if (isPassword) {
            eyeOpen.classList.add('hidden');
            eyeClosed.classList.remove('hidden');
        } else {
            eyeOpen.classList.remove('hidden');
            eyeClosed.classList.add('hidden');
        }
    }

    /**
     * Render password history
     */
    renderHistory() {
        const history = this.userManager.getHistory();

        if (history.length === 0) {
            this.emptyHistory.style.display = 'flex';
            this.clearHistoryBtn.style.display = 'none';
            return;
        }

        this.emptyHistory.style.display = 'none';
        this.clearHistoryBtn.style.display = 'flex';

        // Clear existing items (except empty state)
        const existingItems = this.historyList.querySelectorAll('.history-item');
        existingItems.forEach(item => item.remove());

        // Render history items
        history.forEach((entry, index) => {
            const item = this.createHistoryItem(entry, index);
            this.historyList.insertBefore(item, this.emptyHistory);
        });
    }

    /**
     * Create a history item element
     * @param {Object} entry - History entry object
     * @param {number} index - Entry index
     * @returns {HTMLElement} History item element
     */
    createHistoryItem(entry, index) {
        const item = document.createElement('div');
        item.className = 'history-item';
        item.style.animationDelay = `${index * 50}ms`;

        item.innerHTML = `
            <div class="history-item-content">
                <div class="history-password">${this.maskPassword(entry.password)}</div>
                <div class="history-date">${formatDate(entry.date)}</div>
            </div>
            <div class="history-item-actions">
                <button class="icon-btn copy-history" title="Copy Password" data-password="${entry.password}">
                    <svg viewBox="0 0 24 24" fill="none">
                        <path d="M16 1H4C2.9 1 2 1.9 2 3V17H4V3H16V1ZM19 5H8C6.9 5 6 5.9 6 7V21C6 22.1 6.9 23 8 23H19C20.1 23 21 22.1 21 21V7C21 5.9 20.1 5 19 5ZM19 21H8V7H19V21Z" fill="currentColor"/>
                    </svg>
                </button>
                <button class="icon-btn toggle-history" title="Show/Hide Password" data-index="${index}">
                    <svg class="eye-open" viewBox="0 0 24 24" fill="none">
                        <path d="M12 4.5C7 4.5 2.73 7.61 1 12C2.73 16.39 7 19.5 12 19.5C17 19.5 21.27 16.39 23 12C21.27 7.61 17 4.5 12 4.5ZM12 17C9.24 17 7 14.76 7 12C7 9.24 9.24 7 12 7C14.76 7 17 9.24 17 12C17 14.76 14.76 17 12 17ZM12 9C10.34 9 9 10.34 9 12C9 13.66 10.34 15 12 15C13.66 15 15 13.66 15 12C15 10.34 13.66 9 12 9Z" fill="currentColor"/>
                    </svg>
                    <svg class="eye-closed hidden" viewBox="0 0 24 24" fill="none">
                        <path d="M12 7C14.76 7 17 9.24 17 12C17 12.65 16.87 13.26 16.64 13.83L19.56 16.75C21.07 15.49 22.26 13.86 22.99 12C21.26 7.61 16.99 4.5 11.99 4.5C10.59 4.5 9.25 4.75 8.01 5.2L10.17 7.36C10.74 7.13 11.35 7 12 7ZM2 4.27L4.28 6.55L4.74 7.01C3.08 8.3 1.78 10.02 1 12C2.73 16.39 7 19.5 12 19.5C13.55 19.5 15.03 19.2 16.38 18.66L16.8 19.08L19.73 22L21 20.73L3.27 3L2 4.27ZM7.53 9.8L9.08 11.35C9.03 11.56 9 11.78 9 12C9 13.66 10.34 15 12 15C12.22 15 12.44 14.97 12.65 14.92L14.2 16.47C13.53 16.8 12.79 17 12 17C9.24 17 7 14.76 7 12C7 11.21 7.2 10.47 7.53 9.8ZM11.84 9.02L14.99 12.17L15.01 12.01C15.01 10.35 13.67 9.01 12.01 9.01L11.84 9.02Z" fill="currentColor"/>
                    </svg>
                </button>
            </div>
        `;

        // Add event listeners
        const copyBtn = item.querySelector('.copy-history');
        copyBtn.addEventListener('click', async () => {
            const success = await this.clipboardManager.copy(entry.password);
            if (success) {
                this.toastManager.success('Password copied!');
            }
        });

        const toggleBtn = item.querySelector('.toggle-history');
        const passwordDisplay = item.querySelector('.history-password');
        let isHidden = true;

        toggleBtn.addEventListener('click', () => {
            isHidden = !isHidden;
            passwordDisplay.textContent = isHidden ? this.maskPassword(entry.password) : entry.password;
            toggleBtn.querySelector('.eye-open').classList.toggle('hidden');
            toggleBtn.querySelector('.eye-closed').classList.toggle('hidden');
        });

        return item;
    }

    /**
     * Mask password for display
     * @param {string} password - Password to mask
     * @returns {string} Masked password
     */
    maskPassword(password) {
        if (password.length <= 4) {
            return '•'.repeat(password.length);
        }
        return password.substring(0, 2) + '•'.repeat(password.length - 4) + password.substring(password.length - 2);
    }

    /**
     * Clear password history
     */
    clearHistory() {
        if (confirm('Are you sure you want to clear all password history?')) {
            this.userManager.clearHistory();
            this.renderHistory();
            this.toastManager.success('History cleared');
        }
    }
}

// ============================================================
// APPLICATION INITIALIZATION
// ============================================================

/**
 * Initialize the application when DOM is ready
 */
document.addEventListener('DOMContentLoaded', () => {
    // Create UI controller instance
    const app = new UIController();

    // Log initialization (for debugging)
    console.log('SecureVault initialized successfully');
    console.log('Version: 1.0.0');
});
// LoginPage.js
import { signIn, signUp } from '../lib/supabase.js';
import { subscribe, getAuthState, logout, initAuth } from '../lib/AuthContext.js';

export function createLoginPage(onLoginSuccess) {
  const container = document.createElement('div');
  container.id = 'login-page';
  container.innerHTML = `
    <div class="login-container">
      <div class="login-card">
        <div class="login-header">
          <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            <path d="M9 12l2 2 4-4"/>
          </svg>
          <h1>Security Scanner</h1>
          <p class="login-subtitle">Sign in to continue</p>
        </div>

        <div class="login-form" id="login-form">
          <div class="form-group">
            <label for="login-email">Email</label>
            <input type="email" id="login-email" placeholder="you@company.com" autocomplete="email" required>
          </div>
          <div class="form-group">
            <label for="login-password">Password</label>
            <input type="password" id="login-password" placeholder="••••••••" autocomplete="current-password" required>
          </div>
          <button type="button" class="btn btn-primary btn-block" id="btn-login">Sign In</button>
          <p class="login-error" id="login-error" style="display: none;"></p>
        </div>

        <div class="login-footer">
          <p>Don't have an account? <button type="button" id="btn-switch-register">Create one</button></p>
          <p class="login-legal">By using Security Scanner you agree to our
            <a href="https://gabf48.github.io/terms.html" class="external-link" data-url="https://gabf48.github.io/terms.html">Terms</a>
            and
            <a href="https://gabf48.github.io/privacy.html" class="external-link" data-url="https://gabf48.github.io/privacy.html">Privacy Policy</a>.
          </p>
        </div>
      </div>
    </div>

    <!-- Register Form (hidden initially) -->
    <div class="login-card" id="register-card" style="display: none;">
      <div class="login-header">
        <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          <path d="M9 12l2 2 4-4"/>
        </svg>
        <h1>Create Account</h1>
        <p class="login-subtitle">Register to use Security Scanner</p>
      </div>

      <div class="login-form" id="register-form">
        <div class="form-group">
          <label for="register-email">Email</label>
          <input type="email" id="register-email" placeholder="you@company.com" autocomplete="email" required>
        </div>
        <div class="form-group">
          <label for="register-password">Password</label>
          <input type="password" id="register-password" placeholder="Min 8 characters" autocomplete="new-password" required minlength="8">
        </div>
        <div class="form-group">
          <label for="register-confirm">Confirm Password</label>
          <input type="password" id="register-confirm" placeholder="••••••••" autocomplete="new-password" required>
        </div>
        <button type="button" class="btn btn-primary btn-block" id="btn-register">Create Account</button>
        <p class="login-error" id="register-error" style="display: none;"></p>
      </div>

      <div class="login-footer">
        <p>Already have an account? <button type="button" id="btn-switch-login">Sign in</button></p>
        <p class="login-legal">By creating an account you agree to our
          <a href="https://gabf48.github.io/terms.html" class="external-link" data-url="https://gabf48.github.io/terms.html">Terms</a>
          and
          <a href="https://gabf48.github.io/privacy.html" class="external-link" data-url="https://gabf48.github.io/privacy.html">Privacy Policy</a>.
        </p>
      </div>
    </div>
  `;

  // Styles
  const style = document.createElement('style');
  style.textContent = `
    #login-page {
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      min-height: 100vh;
      padding: 20px;
      background: var(--bg-primary);
    }
    .login-container, #register-card {
      width: 100%;
      max-width: 400px;
    }
    .login-card {
      background: var(--bg-secondary);
      border: 1px solid var(--border-color);
      border-radius: var(--radius-lg);
      padding: 32px;
      box-shadow: var(--shadow-lg);
    }
    .login-header {
      text-align: center;
      margin-bottom: 24px;
    }
    .login-header svg {
      color: var(--primary);
      margin-bottom: 12px;
    }
    .login-header h1 {
      font-size: 24px;
      font-weight: 700;
      margin-bottom: 4px;
      color: var(--text-primary);
    }
    .login-subtitle {
      color: var(--text-secondary);
      font-size: 14px;
    }
    .form-group {
      margin-bottom: 16px;
    }
    .form-group label {
      display: block;
      font-size: 13px;
      font-weight: 500;
      color: var(--text-secondary);
      margin-bottom: 6px;
    }
    .form-group input {
      width: 100%;
      padding: 12px 14px;
      border: 1px solid var(--border-color);
      border-radius: var(--radius);
      background: var(--bg-secondary);
      color: var(--text-primary);
      font-size: 14px;
      transition: border-color var(--transition), box-shadow var(--transition);
    }
    .form-group input:focus {
      outline: none;
      border-color: var(--border-focus);
      box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.15);
    }
    .form-group input::placeholder {
      color: var(--text-muted);
    }
    .btn-block {
      width: 100%;
      padding: 14px;
      font-size: 15px;
    }
    .btn-block:disabled {
      opacity: 0.7;
      cursor: not-allowed;
    }
    .login-error {
      color: var(--danger);
      font-size: 13px;
      text-align: center;
      margin-top: 12px;
      min-height: 20px;
    }
    .login-footer {
      text-align: center;
      margin-top: 20px;
      padding-top: 20px;
      border-top: 1px solid var(--border-color);
      color: var(--text-secondary);
      font-size: 13px;
    }
    .login-footer button {
      background: none;
      border: none;
      color: var(--primary);
      font-weight: 600;
      cursor: pointer;
      padding: 0;
      font-size: 13px;
    }
    .login-footer button:hover {
      text-decoration: underline;
    }
    .login-legal {
      margin-top: 10px;
      font-size: 11px;
      color: var(--text-muted);
    }
    .login-legal a {
      color: var(--primary);
      text-decoration: none;
    }
    .login-legal a:hover {
      text-decoration: underline;
    }
    .spinner {
      display: inline-block;
      width: 18px;
      height: 18px;
      border: 2px solid rgba(255,255,255,0.3);
      border-radius: 50%;
      border-top-color: white;
      animation: spin 0.8s linear infinite;
      margin-right: 8px;
      vertical-align: middle;
    }
    @keyframes spin {
      to { transform: rotate(360deg); }
    }
  `;
  document.head.appendChild(style);

  // Login form logic
  const loginForm = container.querySelector('#login-form');
  const registerCard = container.querySelector('#register-card');
  const registerForm = container.querySelector('#register-form');

  const btnLogin = container.querySelector('#btn-login');
  const btnRegister = container.querySelector('#btn-register');
  const btnSwitchRegister = container.querySelector('#btn-switch-register');
  const btnSwitchLogin = container.querySelector('#btn-switch-login');

  const loginError = container.querySelector('#login-error');
  const registerError = container.querySelector('#register-error');

  const loginEmail = container.querySelector('#login-email');
  const loginPassword = container.querySelector('#login-password');
  const registerEmail = container.querySelector('#register-email');
  const registerPassword = container.querySelector('#register-password');
  const registerConfirm = container.querySelector('#register-confirm');

  function showError(el, msg) {
    el.textContent = msg;
    el.style.display = 'block';
  }
  function hideError(el) {
    el.style.display = 'none';
  }
  function setLoading(btn, loading) {
    btn.disabled = loading;
    if (loading) {
      btn.innerHTML = '<span class="spinner"></span>Please wait...';
    }
  }

  // Switch between login/register
  btnSwitchRegister.addEventListener('click', () => {
    loginForm.parentElement.style.display = 'none';
    registerCard.style.display = 'block';
    hideError(loginError);
    loginEmail.value = '';
    loginPassword.value = '';
  });

  btnSwitchLogin.addEventListener('click', () => {
    loginForm.parentElement.style.display = 'block';
    registerCard.style.display = 'none';
    hideError(registerError);
    registerEmail.value = '';
    registerPassword.value = '';
    registerConfirm.value = '';
  });

  // Login handler
  btnLogin.addEventListener('click', async () => {
    hideError(loginError);
    const email = loginEmail.value.trim();
    const password = loginPassword.value;

    if (!email || !password) {
      showError(loginError, 'Please enter email and password');
      return;
    }

    setLoading(btnLogin, true);
    try {
      await signIn(email, password);
      onLoginSuccess();
    } catch (err) {
      showError(loginError, err.message || 'Invalid credentials');
    } finally {
      setLoading(btnLogin, false);
      if (!btnLogin.disabled) btnLogin.textContent = 'Sign In';
    }
  });

  // Register handler
  btnRegister.addEventListener('click', async () => {
    hideError(registerError);
    const email = registerEmail.value.trim();
    const password = registerPassword.value;
    const confirm = registerConfirm.value;

    if (!email || !password) {
      showError(registerError, 'Please fill all fields');
      return;
    }
    if (password !== confirm) {
      showError(registerError, 'Passwords do not match');
      return;
    }
    if (password.length < 8) {
      showError(registerError, 'Password must be at least 8 characters');
      return;
    }

    setLoading(btnRegister, true);
    try {
      await signUp(email, password);
      showError(registerError, 'Account created! Please check your email to confirm.');
      registerError.style.color = 'var(--success)';
      setTimeout(() => {
        btnSwitchLogin.click();
      }, 2000);
    } catch (err) {
      showError(registerError, err.message || 'Registration failed');
    } finally {
      setLoading(btnRegister, false);
      if (!btnRegister.disabled) btnRegister.textContent = 'Create Account';
    }
  });

  // Enter key support
  [loginEmail, loginPassword].forEach(input => {
    input.addEventListener('keypress', (e) => {
      if (e.key === 'Enter') btnLogin.click();
    });
  });
  [registerEmail, registerPassword, registerConfirm].forEach(input => {
    input.addEventListener('keypress', (e) => {
      if (e.key === 'Enter') btnRegister.click();
    });
  });

  return container;
}
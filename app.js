(function (root) {
  'use strict';

  const validators = root.RegexValidators;
  if (!validators) {
    throw new Error('RegexValidators must be loaded before app.js.');
  }

  const FIELD_ORDER = ['password', 'username', 'email'];

  // Centralized UI text constants (no magic strings)
  const UI_TEXT = {
    submitSuccess: 'Form submitted successfully',
    summarySingle: '1 field has errors. Please review the highlighted field below.',
    summaryMultiple: function (count) {
      return count + ' fields have errors. Please review the highlighted fields below.';
    },
    showPassword: 'Show',
    hidePassword: 'Hide',
    showPasswordLabel: 'Show password',
    hidePasswordLabel: 'Hide password',
    checklistCapitals: function (found, required) {
      return 'Capitals ' + found + '/' + required;
    },
    checklistSymbols: function (found, required) {
      return 'Symbols ' + found + '/' + required;
    },
    checklistHyphens: function (found, required) {
      return 'Hyphens ' + found + '/' + required;
    },
    checklistLength: function (found, required) {
      return 'Length ' + found + '/' + required;
    },
    iconError: '!',
    iconSuccess: '\u2713',
    iconPending: '\u25CB',
  };

  const DOUBLE_SUBMIT_GUARD_MS = 400;

  const form = document.getElementById('registration-form');
  const errorSummary = document.getElementById('error-summary');
  const successStatus = document.getElementById('success-status');
  const togglePasswordBtn = document.getElementById('toggle-password');
  const resetBtn = document.getElementById('reset-btn');
  const passwordChecklist = document.getElementById('password-checklist');

  const fieldElements = {
    password: {
      input: document.getElementById('password'),
      group: document.querySelector('[data-field="password"]'),
      errorList: document.getElementById('password-errors'),
      validBadge: document.getElementById('password-valid-badge'),
      validate: validators.validatePassword,
    },
    username: {
      input: document.getElementById('username'),
      group: document.querySelector('[data-field="username"]'),
      errorList: document.getElementById('username-errors'),
      validBadge: document.getElementById('username-valid-badge'),
      validate: validators.validateUsername,
    },
    email: {
      input: document.getElementById('email'),
      group: document.querySelector('[data-field="email"]'),
      errorList: document.getElementById('email-errors'),
      validBadge: document.getElementById('email-valid-badge'),
      validate: validators.validateEmail,
    },
  };

  const checklistItems = {
    capitals: passwordChecklist.querySelector('[data-counter="capitals"]'),
    symbols: passwordChecklist.querySelector('[data-counter="symbols"]'),
    hyphens: passwordChecklist.querySelector('[data-counter="hyphens"]'),
    length: passwordChecklist.querySelector('[data-counter="length"]'),
  };

  // Tracks whether the user has attempted to submit at least once.
  let hasSubmitted = false;
  // Tracks fields that already have a visible error (e.g., from blur before submit)
  // so fixing them clears errors immediately as the user types.
  const fieldHasVisibleError = {
    password: false,
    username: false,
    email: false,
  };
  let justSubmitted = false;
  let justSubmittedTimer = null;

  /**
   * Reads current form values from the DOM without storing or logging the password.
   *
   * @returns {{ password: string, username: string, email: string }}
   */
  function getFormValues() {
    return {
      password: fieldElements.password.input.value,
      username: fieldElements.username.input.value,
      email: fieldElements.email.input.value,
    };
  }

  /**
   * Renders error messages (or valid state) for a single field using textContent only.
   *
   * @param {string} fieldName
   * @param {{ valid: boolean, errors: string[] }} result
   */
  function renderErrors(fieldName, result) {
    const field = fieldElements[fieldName];
    if (!field) {
      return;
    }

    field.errorList.textContent = '';

    if (result.valid) {
      fieldHasVisibleError[fieldName] = false;
      field.input.removeAttribute('aria-invalid');
      field.group.classList.remove('is-invalid');
      field.group.classList.add('is-valid');
      field.errorList.hidden = true;
      field.validBadge.hidden = false;
      return;
    }

    fieldHasVisibleError[fieldName] = true;
    field.input.setAttribute('aria-invalid', 'true');
    field.group.classList.remove('is-valid');
    field.group.classList.add('is-invalid');
    field.validBadge.hidden = true;

    result.errors.forEach(function (message) {
      const li = document.createElement('li');
      li.className = 'error-item';

      const icon = document.createElement('span');
      icon.setAttribute('aria-hidden', 'true');
      icon.textContent = UI_TEXT.iconError;

      const text = document.createElement('span');
      text.textContent = message;

      li.appendChild(icon);
      li.appendChild(text);
      field.errorList.appendChild(li);
    });

    field.errorList.hidden = false;
  }

  /**
   * Clears validation errors, ARIA invalid markers, and valid badges for a single field
   * or all fields when no fieldName is provided.
   *
   * @param {string} [fieldName]
   */
  function clearErrors(fieldName) {
    const targets = fieldName ? [fieldName] : FIELD_ORDER;

    targets.forEach(function (name) {
      const field = fieldElements[name];
      if (!field) {
        return;
      }
      fieldHasVisibleError[name] = false;
      field.input.removeAttribute('aria-invalid');
      field.group.classList.remove('is-invalid', 'is-valid');
      field.errorList.textContent = '';
      field.errorList.hidden = true;
      field.validBadge.hidden = true;
    });

    if (!fieldName) {
      hideBanner(errorSummary);
    }
  }

  /**
   * Displays a status/alert banner with an icon and plain text (never innerHTML).
   *
   * @param {HTMLElement} bannerEl
   * @param {string} iconText
   * @param {string} message
   */
  function showBanner(bannerEl, iconText, message) {
    bannerEl.textContent = '';

    const icon = document.createElement('span');
    icon.setAttribute('aria-hidden', 'true');
    icon.textContent = iconText;

    const text = document.createElement('span');
    text.textContent = message;

    bannerEl.appendChild(icon);
    bannerEl.appendChild(text);
    bannerEl.hidden = false;
  }

  /**
   * Hides and clears a banner element.
   *
   * @param {HTMLElement} bannerEl
   */
  function hideBanner(bannerEl) {
    bannerEl.textContent = '';
    bannerEl.hidden = true;
  }

  /**
   * Updates the role="alert" error summary with the number of invalid fields.
   *
   * @param {number} invalidCount
   */
  function updateErrorSummary(invalidCount) {
    if (invalidCount <= 0) {
      hideBanner(errorSummary);
      return;
    }
    const summaryMessage =
      invalidCount === 1
        ? UI_TEXT.summarySingle
        : UI_TEXT.summaryMultiple(invalidCount);
    showBanner(errorSummary, UI_TEXT.iconError, summaryMessage);
  }

  /**
   * Updates the live password progress checklist as the user types.
   *
   * @param {string} passwordValue
   */
  function updatePasswordChecklist(passwordValue) {
    const progress = validators.getPasswordProgress(passwordValue);
    const {
      REQUIRED_CAPITALS,
      REQUIRED_SYMBOLS,
      REQUIRED_HYPHENS,
      PASSWORD_LENGTH,
    } = validators.CONSTANTS;

    updateChecklistRow(
      checklistItems.capitals,
      progress.capitals,
      REQUIRED_CAPITALS,
      UI_TEXT.checklistCapitals(progress.capitals, REQUIRED_CAPITALS)
    );
    updateChecklistRow(
      checklistItems.symbols,
      progress.symbols,
      REQUIRED_SYMBOLS,
      UI_TEXT.checklistSymbols(progress.symbols, REQUIRED_SYMBOLS)
    );
    updateChecklistRow(
      checklistItems.hyphens,
      progress.hyphens,
      REQUIRED_HYPHENS,
      UI_TEXT.checklistHyphens(progress.hyphens, REQUIRED_HYPHENS)
    );
    updateChecklistRow(
      checklistItems.length,
      progress.length,
      PASSWORD_LENGTH,
      UI_TEXT.checklistLength(progress.length, PASSWORD_LENGTH)
    );
  }

  /**
   * Updates one checklist item's text, icon, and met/over state.
   *
   * @param {HTMLElement} itemEl
   * @param {number} count
   * @param {number} target
   * @param {string} labelText
   */
  function updateChecklistRow(itemEl, count, target, labelText) {
    const iconEl = itemEl.querySelector('.checklist-icon');
    const textEl = itemEl.querySelector('.checklist-text');

    textEl.textContent = labelText;
    itemEl.classList.remove('is-met', 'is-over');

    if (count === target) {
      itemEl.classList.add('is-met');
      iconEl.textContent = UI_TEXT.iconSuccess;
    } else if (count > target) {
      itemEl.classList.add('is-over');
      iconEl.textContent = UI_TEXT.iconError;
    } else {
      iconEl.textContent = UI_TEXT.iconPending;
    }
  }

  /**
   * Toggles password input visibility between masked and plain text.
   */
  function togglePasswordVisibility() {
    const passwordInput = fieldElements.password.input;
    const isCurrentlyHidden = passwordInput.type === 'password';

    passwordInput.type = isCurrentlyHidden ? 'text' : 'password';
    togglePasswordBtn.setAttribute('aria-pressed', String(isCurrentlyHidden));
    togglePasswordBtn.setAttribute(
      'aria-label',
      isCurrentlyHidden ? UI_TEXT.hidePasswordLabel : UI_TEXT.showPasswordLabel
    );
    togglePasswordBtn.textContent = isCurrentlyHidden
      ? UI_TEXT.hidePassword
      : UI_TEXT.showPassword;
  }

  /**
   * Resets password visibility back to masked state.
   */
  function resetPasswordVisibility() {
    fieldElements.password.input.type = 'password';
    togglePasswordBtn.setAttribute('aria-pressed', 'false');
    togglePasswordBtn.setAttribute('aria-label', UI_TEXT.showPasswordLabel);
    togglePasswordBtn.textContent = UI_TEXT.showPassword;
  }

  /**
   * Resets all fields, validation states, helper counters, and banners,
   * then focuses the first input field.
   */
  function resetFormState(options) {
    const opts = options || {};
    form.reset();
    hasSubmitted = false;
    clearErrors();
    resetPasswordVisibility();
    updatePasswordChecklist('');

    if (!opts.preserveSuccess) {
      hideBanner(successStatus);
    }

    if (opts.focusFirst !== false) {
      fieldElements[FIELD_ORDER[0]].input.focus();
    }
  }

  /**
   * Handles form submission from both the Submit button and the Enter key.
   *
   * NOTE: Client-side validation is strictly a UX convenience to give immediate
   * feedback. All validation rules MUST be enforced again on the server before
   * persisting or trusting any submitted data.
   *
   * @param {SubmitEvent} event
   */
  function handleSubmit(event) {
    event.preventDefault();

    // Prevent accidental double-click right after a successful submission
    // from flashing empty-field errors over the success message.
    if (justSubmitted) {
      return;
    }

    hasSubmitted = true;
    hideBanner(successStatus);

    const results = validators.validateAll(getFormValues());
    let firstInvalidField = null;
    let invalidCount = 0;

    FIELD_ORDER.forEach(function (fieldName) {
      const fieldResult = results.fields[fieldName];
      renderErrors(fieldName, fieldResult);

      if (!fieldResult.valid) {
        invalidCount += 1;
        if (!firstInvalidField) {
          firstInvalidField = fieldElements[fieldName].input;
        }
      }
    });

    if (!results.valid) {
      updateErrorSummary(invalidCount);
      if (firstInvalidField) {
        firstInvalidField.focus();
      }
      return;
    }

    // Mock success action: never store, display, or log the password.
    hideBanner(errorSummary);
    resetFormState({ preserveSuccess: true, focusFirst: false });
    showBanner(successStatus, UI_TEXT.iconSuccess, UI_TEXT.submitSuccess);

    justSubmitted = true;
    if (justSubmittedTimer) {
      clearTimeout(justSubmittedTimer);
    }
    justSubmittedTimer = setTimeout(function () {
      justSubmitted = false;
      justSubmittedTimer = null;
    }, DOUBLE_SUBMIT_GUARD_MS);
  }

  /**
   * Wires per-field blur and input listeners.
   * - Before first submit: validates on blur.
   * - After first submit (or while a field has a visible error): validates live on input.
   */
  function bindFieldEvents() {
    FIELD_ORDER.forEach(function (fieldName) {
      const field = fieldElements[fieldName];

      field.input.addEventListener('blur', function () {
        if (!hasSubmitted) {
          const result = field.validate(field.input.value);
          renderErrors(fieldName, result);
        }
      });

      field.input.addEventListener('input', function () {
        if (justSubmitted) {
          justSubmitted = false;
          if (justSubmittedTimer) {
            clearTimeout(justSubmittedTimer);
            justSubmittedTimer = null;
          }
        }
        hideBanner(successStatus);

        if (fieldName === 'password') {
          updatePasswordChecklist(field.input.value);
        }

        if (hasSubmitted || fieldHasVisibleError[fieldName]) {
          const result = field.validate(field.input.value);
          renderErrors(fieldName, result);

          if (hasSubmitted) {
            const invalidCount = FIELD_ORDER.filter(function (name) {
              return !fieldElements[name].validate(fieldElements[name].input.value).valid;
            }).length;
            updateErrorSummary(invalidCount);
          }
        }
      });
    });
  }

  form.addEventListener('submit', handleSubmit);
  togglePasswordBtn.addEventListener('click', togglePasswordVisibility);
  resetBtn.addEventListener('click', function () {
    justSubmitted = false;
    if (justSubmittedTimer) {
      clearTimeout(justSubmittedTimer);
      justSubmittedTimer = null;
    }
    resetFormState({ preserveSuccess: false, focusFirst: true });
  });

  bindFieldEvents();
  updatePasswordChecklist('');
})(typeof globalThis !== 'undefined' ? globalThis : window);

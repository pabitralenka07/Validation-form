(function (root) {
  'use strict';

  /**
   * Maximum accepted raw character length before any regex executes.
   * Rejecting oversized inputs up front guarantees O(1) bail-out on huge pastes
   * and protects against performance degradation.
   */
  const MAX_INPUT_LENGTH = 254;

  // Password rule constants
  const PASSWORD_LENGTH = 13;
  const REQUIRED_CAPITALS = 5;
  const REQUIRED_SYMBOLS = 6;
  const REQUIRED_HYPHENS = 2;

  /**
   * Allowed password symbol set defined once as the single source of truth.
   * Hyphen ('-') is intentionally excluded because hyphens are counted separately.
   */
  const PASSWORD_SYMBOLS = '!@#$%^&*()_+=[]{};:,.<>?/~';

  // Username rule constants
  const USERNAME_MIN = 3;
  const USERNAME_MAX = 20;

  // Gmail rule constants
  const EMAIL_LOCAL_MIN = 1;
  const EMAIL_LOCAL_MAX = 64;
  const EMAIL_DOMAIN = 'gmail.com';

  // Centralized user-facing validation messages (no magic strings in logic)
  const MESSAGES = {
    inputTooLong: function (max) {
      return 'Input must not exceed ' + max + ' characters';
    },
    passwordRequired: 'Password is required',
    passwordLength: function (required, found) {
      return 'Must be exactly ' + required + ' characters (found ' + found + ')';
    },
    passwordCapitals: function (required, found) {
      return 'Needs exactly ' + required + ' capital letters (found ' + found + ')';
    },
    passwordSymbols: function (required, found) {
      return 'Needs exactly ' + required + ' allowed symbols (found ' + found + ')';
    },
    passwordHyphens: function (required, found) {
      return 'Needs exactly ' + required + ' hyphens (found ' + found + ')';
    },
    passwordDisallowed:
      "Only A-Z, allowed symbols, and hyphens ('-') are permitted (no lowercase, digits, or spaces)",
    usernameRequired: 'Username is required',
    usernameLettersOnly: 'Letters only, no spaces (ASCII A-Z, a-z only)',
    usernameLength: function (min, max, found) {
      return 'Must be ' + min + ' to ' + max + ' characters (found ' + found + ')';
    },
    emailRequired: 'Gmail address is required',
    emailMissingAt: "Must include '@' and end with @" + EMAIL_DOMAIN,
    emailMultipleAt: "Must contain only one '@' symbol",
    emailMissingLocal: 'Enter a username before @' + EMAIL_DOMAIN,
    emailLocalLength: function (min, max, found) {
      return "Part before '@' must be " + min + ' to ' + max + ' characters (found ' + found + ')';
    },
    emailLocalChars:
      "Only letters, digits, '.', '_', '+', and '-' are allowed before '@'",
    emailEdgeDots: "Cannot start or end with a dot ('.') before '@'",
    emailConsecutiveDots: "Cannot contain consecutive dots ('..') before '@'",
    emailDomain: 'Must be a @' + EMAIL_DOMAIN + ' address (e.g., name@' + EMAIL_DOMAIN + ')',
    emailInvalidFormat: 'Invalid Gmail address format',
  };

  /**
   * Escapes characters that have special meaning inside a RegExp character class [...].
   * Escapes: backslash (\), brackets ([ and ]), caret (^), forward slash (/), and hyphen (-).
   *
   * @param {string} chars
   * @returns {string}
   */
  function escapeForCharClass(chars) {
    return chars.replace(/[\\[\]^/-]/g, '\\$&');
  }

  /**
   * Builds a linear-time positive lookahead enforcing an exact character count
   * for a given character class anywhere in the string.
   *
   * Why this is ReDoS-safe:
   *   [^<class>]* and [<class>] are strictly disjoint sets, so the engine never
   *   backtracks across alternative splits.
   *
   * @param {string} charClassContent - Content valid inside [...]
   * @param {number} exactCount - Exact number of occurrences required
   * @returns {string} Lookahead pattern string
   */
  function buildExactCountLookahead(charClassContent, exactCount) {
    return (
      '(?=(?:[^' +
      charClassContent +
      ']*[' +
      charClassContent +
      ']){' +
      exactCount +
      '}[^' +
      charClassContent +
      ']*$)'
    );
  }

  const CAPITAL_CLASS = 'A-Z';
  const SYMBOL_CLASS = escapeForCharClass(PASSWORD_SYMBOLS);
  const HYPHEN_CLASS = '-';

  /*
   * Password component regexes (shared by count helpers and rule checks):
   * - CAPITAL_CHAR_REGEX: /[A-Z]/g
   *   [A-Z] matches one ASCII uppercase letter; 'g' finds all matches for counting.
   * - SYMBOL_CHAR_REGEX: /[<ESCAPED_SYMBOLS>]/g
   *   Matches one character from PASSWORD_SYMBOLS (hyphen excluded); 'g' finds all matches.
   * - HYPHEN_CHAR_REGEX: /[-]/g
   *   Matches one ASCII hyphen '-'; 'g' finds all matches.
   * - DISALLOWED_PASSWORD_CHAR_REGEX: /[^A-Z<ESCAPED_SYMBOLS>-]/g
   *   Negated class [^...] matches any character NOT in uppercase A-Z, allowed symbols,
   *   or '-' (such as lowercase letters, digits, spaces, or Unicode characters).
   */
  const CAPITAL_CHAR_REGEX = new RegExp('[' + CAPITAL_CLASS + ']', 'g');
  const SYMBOL_CHAR_REGEX = new RegExp('[' + SYMBOL_CLASS + ']', 'g');
  const HYPHEN_CHAR_REGEX = new RegExp('[' + HYPHEN_CLASS + ']', 'g');
  const DISALLOWED_PASSWORD_CHAR_REGEX = new RegExp(
    '[^' + CAPITAL_CLASS + SYMBOL_CLASS + HYPHEN_CLASS + ']',
    'g'
  );

  /*
   * Full Password Regex:
   *   ^                                              Start of string (no trimming)
   *   (?=(?:[^A-Z]*[A-Z]){5}[^A-Z]*$)                Lookahead: exactly 5 capitals A-Z
   *   (?=(?:[^<SYM>]*[<SYM>]){6}[^<SYM>]*$)          Lookahead: exactly 6 allowed symbols
   *   (?=(?:[^-]*-){2}[^-]*$)                        Lookahead: exactly 2 hyphens '-'
   *   [A-Z<SYM>-]{13}                                Only allowed characters, exact length 13
   *   $                                              End of string
   *
   * Why lookaheads + anchored class:
   *   Order does not matter, so three independent disjoint lookaheads verify each
   *   required count while [A-Z<SYM>-]{13} guarantees total length and rejects all
   *   other characters in linear time.
   */
  const PASSWORD_REGEX = new RegExp(
    '^' +
      buildExactCountLookahead(CAPITAL_CLASS, REQUIRED_CAPITALS) +
      buildExactCountLookahead(SYMBOL_CLASS, REQUIRED_SYMBOLS) +
      buildExactCountLookahead(HYPHEN_CLASS, REQUIRED_HYPHENS) +
      '[' +
      CAPITAL_CLASS +
      SYMBOL_CLASS +
      HYPHEN_CLASS +
      ']{' +
      PASSWORD_LENGTH +
      '}$'
  );

  /*
   * Username Regexes (evaluated on trimmed input):
   * - USERNAME_REGEX: /^[A-Za-z]{3,20}$/
   *   ^           Start of trimmed string
   *   [A-Za-z]    ASCII letters only (rejects spaces, digits, symbols, Unicode)
   *   {3,20}      Between 3 and 20 characters inclusive
   *   $           End of trimmed string
   *
   * - USERNAME_DISALLOWED_REGEX: /[^A-Za-z]/
   *   Matches the first character that is not an ASCII letter (spaces, digits,
   *   punctuation, accented characters, emoji) so we can report the exact rule failure.
   */
  const USERNAME_REGEX = new RegExp(
    '^[A-Za-z]{' + USERNAME_MIN + ',' + USERNAME_MAX + '}$'
  );
  const USERNAME_DISALLOWED_REGEX = /[^A-Za-z]/;

  /*
   * Gmail Address Regexes (evaluated on trimmed input):
   * - EMAIL_REGEX: /^(?!\.)(?!.*\.\.)[A-Za-z0-9._+-]{1,64}(?<!\.)@gmail\.com$/i
   *   ^                        Start of trimmed string
   *   (?!\.)                   Negative lookahead: local part cannot start with '.'
   *   (?!.*\.\.)               Negative lookahead: no consecutive dots '..' anywhere
   *   [A-Za-z0-9._+-]{1,64}    1 to 64 allowed local-part characters (no nested quantifiers)
   *   (?<!\.)                  Negative lookbehind: char right before '@' cannot be '.'
   *   @gmail\.com              Literal '@gmail.com' domain (escaped dot '\.' matches literal '.')
   *   $                        End of trimmed string (rejects gmail.com.evil.com, gmail.co, etc.)
   *   /i                       Case-insensitive domain match (e.g. @GMAIL.COM is accepted)
   *
   * Sub-rule regexes used to report every failing rule clearly:
   * - EMAIL_LOCAL_DISALLOWED_REGEX: /[^A-Za-z0-9._+-]/
   *   Detects disallowed characters (spaces, Unicode, special punctuation) in local part.
   * - EMAIL_EDGE_DOT_REGEX: /^\.|\.$/
   *   ^ matches leading dot; | separates alternatives; \.$ matches trailing dot.
   * - EMAIL_CONSECUTIVE_DOTS_REGEX: /\.\./
   *   Matches two adjacent literal dots anywhere in the local part.
   * - EMAIL_DOMAIN_REGEX: /^gmail\.com$/i
   *   Anchors ^ and $ around exact 'gmail.com' (case-insensitive) so lookalike domains fail.
   */
  const EMAIL_REGEX = new RegExp(
    '^(?!\\.)(?!.*\\.\\.)[A-Za-z0-9._+-]{' +
      EMAIL_LOCAL_MIN +
      ',' +
      EMAIL_LOCAL_MAX +
      '}(?<!\\.)@gmail\\.com$',
    'i'
  );
  const EMAIL_LOCAL_DISALLOWED_REGEX = /[^A-Za-z0-9._+-]/;
  const EMAIL_EDGE_DOT_REGEX = /^\.|\.$/;
  const EMAIL_CONSECUTIVE_DOTS_REGEX = /\.\./;
  const EMAIL_DOMAIN_REGEX = /^gmail\.com$/i;

  /**
   * Counts how many non-overlapping matches a regex finds in a string.
   * Resets lastIndex if the regex carries the global flag to stay completely pure.
   *
   * @param {string} str
   * @param {RegExp} regex
   * @returns {number}
   */
  function countMatches(str, regex) {
    if (typeof str !== 'string' || !(regex instanceof RegExp)) {
      return 0;
    }
    const globalRegex = regex.global
      ? new RegExp(regex.source, regex.flags)
      : new RegExp(regex.source, regex.flags + 'g');
    const matches = str.match(globalRegex);
    return matches ? matches.length : 0;
  }

  /**
   * Counts uppercase ASCII letters (A-Z) in a string.
   *
   * @param {string} value
   * @returns {number}
   */
  function countCapitals(value) {
    return countMatches(value, CAPITAL_CHAR_REGEX);
  }

  /**
   * Counts allowed symbols (from PASSWORD_SYMBOLS) in a string.
   *
   * @param {string} value
   * @returns {number}
   */
  function countSymbols(value) {
    return countMatches(value, SYMBOL_CHAR_REGEX);
  }

  /**
   * Counts hyphens ('-') in a string.
   *
   * @param {string} value
   * @returns {number}
   */
  function countHyphens(value) {
    return countMatches(value, HYPHEN_CHAR_REGEX);
  }

  /**
   * Counts characters not allowed in a password.
   *
   * @param {string} value
   * @returns {number}
   */
  function countDisallowedPasswordChars(value) {
    return countMatches(value, DISALLOWED_PASSWORD_CHAR_REGEX);
  }

  /**
   * Returns live progress counts for the password helper checklist.
   * Guards against oversized strings before running regex counters.
   *
   * @param {string} value
   * @returns {{ capitals: number, symbols: number, hyphens: number, length: number, disallowed: number }}
   */
  function getPasswordProgress(value) {
    const safeValue = typeof value === 'string' ? value : '';
    if (safeValue.length > MAX_INPUT_LENGTH) {
      return {
        capitals: 0,
        symbols: 0,
        hyphens: 0,
        length: safeValue.length,
        disallowed: 0,
      };
    }
    return {
      capitals: countCapitals(safeValue),
      symbols: countSymbols(safeValue),
      hyphens: countHyphens(safeValue),
      length: safeValue.length,
      disallowed: countDisallowedPasswordChars(safeValue),
    };
  }

  /**
   * Validates the password without trimming.
   * Reports every failed rule rather than stopping at the first failure.
   *
   * @param {string} value
   * @returns {{ valid: boolean, errors: string[] }}
   */
  function validatePassword(value) {
    const raw = typeof value === 'string' ? value : '';

    if (raw.length > MAX_INPUT_LENGTH) {
      return { valid: false, errors: [MESSAGES.inputTooLong(MAX_INPUT_LENGTH)] };
    }

    if (raw.length === 0) {
      return { valid: false, errors: [MESSAGES.passwordRequired] };
    }

    const errors = [];
    const capitals = countCapitals(raw);
    const symbols = countSymbols(raw);
    const hyphens = countHyphens(raw);
    const disallowed = countDisallowedPasswordChars(raw);

    if (raw.length !== PASSWORD_LENGTH) {
      errors.push(MESSAGES.passwordLength(PASSWORD_LENGTH, raw.length));
    }
    if (capitals !== REQUIRED_CAPITALS) {
      errors.push(MESSAGES.passwordCapitals(REQUIRED_CAPITALS, capitals));
    }
    if (symbols !== REQUIRED_SYMBOLS) {
      errors.push(MESSAGES.passwordSymbols(REQUIRED_SYMBOLS, symbols));
    }
    if (hyphens !== REQUIRED_HYPHENS) {
      errors.push(MESSAGES.passwordHyphens(REQUIRED_HYPHENS, hyphens));
    }
    if (disallowed > 0) {
      errors.push(MESSAGES.passwordDisallowed);
    }

    const valid = errors.length === 0 && PASSWORD_REGEX.test(raw);
    return { valid: valid, errors: errors };
  }

  /**
   * Validates the username after trimming leading and trailing whitespace.
   * Reports every failed rule rather than stopping at the first failure.
   *
   * @param {string} value
   * @returns {{ valid: boolean, errors: string[] }}
   */
  function validateUsername(value) {
    const raw = typeof value === 'string' ? value : '';

    if (raw.length > MAX_INPUT_LENGTH) {
      return { valid: false, errors: [MESSAGES.inputTooLong(MAX_INPUT_LENGTH)] };
    }

    const trimmed = raw.trim();
    if (trimmed.length === 0) {
      return { valid: false, errors: [MESSAGES.usernameRequired] };
    }

    const errors = [];
    if (USERNAME_DISALLOWED_REGEX.test(trimmed)) {
      errors.push(MESSAGES.usernameLettersOnly);
    }
    if (trimmed.length < USERNAME_MIN || trimmed.length > USERNAME_MAX) {
      errors.push(MESSAGES.usernameLength(USERNAME_MIN, USERNAME_MAX, trimmed.length));
    }

    const valid = errors.length === 0 && USERNAME_REGEX.test(trimmed);
    return { valid: valid, errors: errors };
  }

  /**
   * Validates a Gmail address after trimming leading and trailing whitespace.
   * Reports every failed rule rather than stopping at the first failure.
   *
   * @param {string} value
   * @returns {{ valid: boolean, errors: string[] }}
   */
  function validateEmail(value) {
    const raw = typeof value === 'string' ? value : '';

    if (raw.length > MAX_INPUT_LENGTH) {
      return { valid: false, errors: [MESSAGES.inputTooLong(MAX_INPUT_LENGTH)] };
    }

    const trimmed = raw.trim();
    if (trimmed.length === 0) {
      return { valid: false, errors: [MESSAGES.emailRequired] };
    }

    const errors = [];
    const parts = trimmed.split('@');

    if (parts.length === 1) {
      errors.push(MESSAGES.emailMissingAt);
    } else if (parts.length > 2) {
      errors.push(MESSAGES.emailMultipleAt);
      if (!EMAIL_DOMAIN_REGEX.test(parts[parts.length - 1])) {
        errors.push(MESSAGES.emailDomain);
      }
    } else {
      const localPart = parts[0];
      const domainPart = parts[1];

      if (localPart.length === 0) {
        errors.push(MESSAGES.emailMissingLocal);
      } else {
        if (localPart.length < EMAIL_LOCAL_MIN || localPart.length > EMAIL_LOCAL_MAX) {
          errors.push(
            MESSAGES.emailLocalLength(EMAIL_LOCAL_MIN, EMAIL_LOCAL_MAX, localPart.length)
          );
        }
        if (EMAIL_LOCAL_DISALLOWED_REGEX.test(localPart)) {
          errors.push(MESSAGES.emailLocalChars);
        }
        if (EMAIL_EDGE_DOT_REGEX.test(localPart)) {
          errors.push(MESSAGES.emailEdgeDots);
        }
        if (EMAIL_CONSECUTIVE_DOTS_REGEX.test(localPart)) {
          errors.push(MESSAGES.emailConsecutiveDots);
        }
      }

      if (!EMAIL_DOMAIN_REGEX.test(domainPart)) {
        errors.push(MESSAGES.emailDomain);
      }
    }

    if (errors.length === 0 && !EMAIL_REGEX.test(trimmed)) {
      errors.push(MESSAGES.emailInvalidFormat);
    }

    const valid = errors.length === 0 && EMAIL_REGEX.test(trimmed);
    return { valid: valid, errors: errors };
  }

  /**
   * Validates all form fields and aggregates per-field results plus overall validity.
   *
   * @param {{ password?: string, username?: string, email?: string }} values
   * @returns {{
   *   valid: boolean,
   *   fields: {
   *     password: { valid: boolean, errors: string[] },
   *     username: { valid: boolean, errors: string[] },
   *     email: { valid: boolean, errors: string[] }
   *   }
   * }}
   */
  function validateAll(values) {
    const safeValues = values || {};
    const passwordResult = validatePassword(safeValues.password);
    const usernameResult = validateUsername(safeValues.username);
    const emailResult = validateEmail(safeValues.email);

    return {
      valid: passwordResult.valid && usernameResult.valid && emailResult.valid,
      fields: {
        password: passwordResult,
        username: usernameResult,
        email: emailResult,
      },
    };
  }

  const api = {
    CONSTANTS: {
      MAX_INPUT_LENGTH: MAX_INPUT_LENGTH,
      PASSWORD_LENGTH: PASSWORD_LENGTH,
      REQUIRED_CAPITALS: REQUIRED_CAPITALS,
      REQUIRED_SYMBOLS: REQUIRED_SYMBOLS,
      REQUIRED_HYPHENS: REQUIRED_HYPHENS,
      PASSWORD_SYMBOLS: PASSWORD_SYMBOLS,
      USERNAME_MIN: USERNAME_MIN,
      USERNAME_MAX: USERNAME_MAX,
      EMAIL_LOCAL_MIN: EMAIL_LOCAL_MIN,
      EMAIL_LOCAL_MAX: EMAIL_LOCAL_MAX,
      EMAIL_DOMAIN: EMAIL_DOMAIN,
    },
    MESSAGES: MESSAGES,
    REGEXES: {
      PASSWORD_REGEX: PASSWORD_REGEX,
      USERNAME_REGEX: USERNAME_REGEX,
      EMAIL_REGEX: EMAIL_REGEX,
    },
    countMatches: countMatches,
    countCapitals: countCapitals,
    countSymbols: countSymbols,
    countHyphens: countHyphens,
    countDisallowedPasswordChars: countDisallowedPasswordChars,
    getPasswordProgress: getPasswordProgress,
    validatePassword: validatePassword,
    validateUsername: validateUsername,
    validateEmail: validateEmail,
    validateAll: validateAll,
  };

  // Expose on global namespace for direct <script> usage in browsers
  root.RegexValidators = api;

  // Support CommonJS require() for Node.js tests
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);

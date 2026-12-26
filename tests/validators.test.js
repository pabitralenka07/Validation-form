'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  CONSTANTS,
  countMatches,
  countCapitals,
  countSymbols,
  countHyphens,
  getPasswordProgress,
  validatePassword,
  validateUsername,
  validateEmail,
  validateAll,
} = require('../validators.js');

test('count helpers count exact character categories', () => {
  assert.equal(countMatches('aaBBcc', /[A-Z]/g), 2);
  assert.equal(countCapitals('A!B@C#D$E%-^-'), 5);
  assert.equal(countSymbols('A!B@C#D$E%-^-'), 6);
  assert.equal(countHyphens('A!B@C#D$E%-^-'), 2);
});

test('validatePassword accepts valid 13-character passwords across orderings and all 26 symbols', () => {
  const validPasswords = [
    'ABCDE!@#$%^--',
    '--ABCDE!@#$%^',
    'A!B@C#D$E%-^-',
    'ABCDE&*()_+--',
    'ABCDE=[]{};--',
    'ABCDE:,.<>?--',
    'ABCDE/~!@#$--',
    '[]{};:A-B-CDE',
    '_*+=()Z-Y-XWV',
  ];

  for (const pwd of validPasswords) {
    assert.equal(pwd.length, CONSTANTS.PASSWORD_LENGTH, 'Test password must be 13 chars: ' + pwd);
    const result = validatePassword(pwd);
    assert.equal(result.valid, true, 'Expected valid for ' + pwd + ': ' + result.errors.join('; '));
    assert.deepEqual(result.errors, []);
  }
});

test('validatePassword rejects wrong counts, wrong length, disallowed chars, and spaces without trimming', () => {
  // 4 capitals instead of 5 (length 12)
  let res = validatePassword('ABCD!@#$%^--');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('13 characters (found 12)')));
  assert.ok(res.errors.some((e) => e.includes('5 capital letters (found 4)')));

  // 6 capitals instead of 5 (length 14)
  res = validatePassword('ABCDEF!@#$%^--');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('13 characters (found 14)')));
  assert.ok(res.errors.some((e) => e.includes('5 capital letters (found 6)')));

  // 5 symbols instead of 6 (length 12)
  res = validatePassword('ABCDE!@#$%--');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('6 allowed symbols (found 5)')));

  // 7 symbols instead of 6 (length 14)
  res = validatePassword('ABCDE!@#$%^&--');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('6 allowed symbols (found 7)')));

  // 1 hyphen instead of 2 (length 12)
  res = validatePassword('ABCDE!@#$%^-');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('2 hyphens (found 1)')));

  // 3 hyphens instead of 2 (length 14)
  res = validatePassword('ABCDE!@#$%^---');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('2 hyphens (found 3)')));

  // Hyphen used where a symbol is needed (5 caps, 5 symbols, 3 hyphens, length 13)
  res = validatePassword('ABCDE!@#$%---');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('6 allowed symbols (found 5)')));
  assert.ok(res.errors.some((e) => e.includes('2 hyphens (found 3)')));

  // Lowercase letter replacing a capital (length 13, 4 caps, 1 disallowed)
  res = validatePassword('aBCDE!@#$%^--');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('5 capital letters (found 4)')));
  assert.ok(res.errors.some((e) => e.includes('Only A-Z')));

  // Digit included (length 13)
  res = validatePassword('1BCDE!@#$%^--');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('Only A-Z')));

  // Space included and surrounding spaces NOT trimmed
  res = validatePassword(' ABCDE!@#$%^-- ');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('13 characters (found 15)')));
  assert.ok(res.errors.some((e) => e.includes('Only A-Z')));

  res = validatePassword('ABCDE!@#$% - ');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('Only A-Z')));

  // Valid password plus one extra character (14 chars)
  res = validatePassword('ABCDE!@#$%^--!');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('13 characters (found 14)')));
  assert.ok(res.errors.some((e) => e.includes('6 allowed symbols (found 7)')));

  // Empty password
  res = validatePassword('');
  assert.equal(res.valid, false);
  assert.deepEqual(res.errors, ['Password is required']);

  // Unicode / emoji in password
  res = validatePassword('ÉBCDE!@#$%^--');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('5 capital letters (found 4)')));
  assert.ok(res.errors.some((e) => e.includes('Only A-Z')));
});

test('getPasswordProgress returns live counts for checklist', () => {
  assert.deepEqual(getPasswordProgress('AB!@-'), {
    capitals: 2,
    symbols: 2,
    hyphens: 1,
    length: 5,
    disallowed: 0,
  });
});

test('validateUsername accepts valid ASCII letter usernames and trims outer whitespace', () => {
  assert.deepEqual(validateUsername('abc'), { valid: true, errors: [] });
  assert.deepEqual(validateUsername('Alice'), { valid: true, errors: [] });
  assert.deepEqual(validateUsername('a'.repeat(20)), { valid: true, errors: [] });
  assert.deepEqual(validateUsername('  Alice  '), { valid: true, errors: [] });
});

test('validateUsername rejects invalid lengths, spaces, digits, symbols, empty, and Unicode', () => {
  // Too short (2)
  let res = validateUsername('ab');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('3 to 20 characters (found 2)')));

  // Too long (21)
  res = validateUsername('a'.repeat(21));
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('3 to 20 characters (found 21)')));

  // Internal space
  res = validateUsername('john doe');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('Letters only, no spaces')));

  // Digit
  res = validateUsername('john1');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('Letters only, no spaces')));

  // Symbol
  res = validateUsername('john_');
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('Letters only, no spaces')));

  // Empty & whitespace-only
  assert.deepEqual(validateUsername(''), { valid: false, errors: ['Username is required'] });
  assert.deepEqual(validateUsername('   \t  '), { valid: false, errors: ['Username is required'] });

  // Unicode (accented letters, emoji, full-width Latin)
  for (const unicodeName of ['José', 'Alice😀', 'ＡＢＣＤ']) {
    res = validateUsername(unicodeName);
    assert.equal(res.valid, false, 'Expected invalid for ' + unicodeName);
    assert.ok(res.errors.some((e) => e.includes('Letters only, no spaces')));
  }

  // Multiple failed rules reported together (short AND invalid char)
  res = validateUsername('a1');
  assert.equal(res.valid, false);
  assert.equal(res.errors.length, 2);
});

test('validateEmail accepts valid Gmail addresses (case-insensitive domain, trimmed)', () => {
  const validEmails = [
    'user@gmail.com',
    'User.Name+tag@GMAIL.COM',
    '  alice_123-test@Gmail.Com  ',
    'a@gmail.com',
    'a'.repeat(64) + '@gmail.com',
  ];

  for (const email of validEmails) {
    const res = validateEmail(email);
    assert.equal(res.valid, true, 'Expected valid for ' + email + ': ' + res.errors.join('; '));
    assert.deepEqual(res.errors, []);
  }
});

test('validateEmail rejects non-Gmail domains, malformed local parts, spaces, empty, and Unicode', () => {
  const invalidEmails = [
    'user@yahoo.com',
    'user@gmail.co',
    'user@gmail.com.evil.com',
    'user@notgmail.com',
    '@gmail.com',
    'user@@gmail.com',
    '.user@gmail.com',
    'user.@gmail.com',
    'us..er@gmail.com',
    'user @gmail.com',
    'José@gmail.com',
    'user😀@gmail.com',
    'a'.repeat(65) + '@gmail.com',
    'usergmail.com',
    '',
    '   ',
  ];

  for (const email of invalidEmails) {
    const res = validateEmail(email);
    assert.equal(res.valid, false, 'Expected invalid for ' + email);
    assert.ok(res.errors.length > 0, 'Expected error messages for ' + email);
  }

  // Multiple failed rules in local part & domain reported together
  const multiFail = validateEmail('.us..er.@yahoo.com');
  assert.equal(multiFail.valid, false);
  assert.ok(multiFail.errors.length >= 3);
});

test('100,000-character input is rejected immediately by max-length guard', () => {
  const hugeString = 'A'.repeat(100000);
  const start = performance.now();

  const pwdRes = validatePassword(hugeString);
  const userRes = validateUsername(hugeString);
  const emailRes = validateEmail(hugeString + '@gmail.com');

  const elapsedMs = performance.now() - start;

  assert.equal(pwdRes.valid, false);
  assert.equal(userRes.valid, false);
  assert.equal(emailRes.valid, false);
  assert.ok(pwdRes.errors[0].includes('254'));
  assert.ok(userRes.errors[0].includes('254'));
  assert.ok(emailRes.errors[0].includes('254'));
  assert.ok(elapsedMs < 50, 'Expected guard to finish in <50ms, took ' + elapsedMs + 'ms');
});

test('validateAll aggregates per-field results and overall validity', () => {
  const invalidAll = validateAll({
    password: 'bad',
    username: 'a1',
    email: 'user@yahoo.com',
  });
  assert.equal(invalidAll.valid, false);
  assert.equal(invalidAll.fields.password.valid, false);
  assert.equal(invalidAll.fields.username.valid, false);
  assert.equal(invalidAll.fields.email.valid, false);

  const partiallyValid = validateAll({
    password: 'ABCDE!@#$%^--',
    username: 'Alice',
    email: 'user@notgmail.com',
  });
  assert.equal(partiallyValid.valid, false);
  assert.equal(partiallyValid.fields.password.valid, true);
  assert.equal(partiallyValid.fields.username.valid, true);
  assert.equal(partiallyValid.fields.email.valid, false);

  const validAll = validateAll({
    password: 'ABCDE!@#$%^--',
    username: '  Alice  ',
    email: 'User.Name+tag@GMAIL.COM',
  });
  assert.equal(validAll.valid, true);
  assert.equal(validAll.fields.password.valid, true);
  assert.equal(validAll.fields.username.valid, true);
  assert.equal(validAll.fields.email.valid, true);
});

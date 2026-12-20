/*
 * passphrase.js — generating and judging passphrases.
 *
 * Every other layer in GLINT defends a secret that a human chose, so this is
 * where the real security of a file usually lives.
 *
 * Words are built from syllables rather than a dictionary, deliberately: a
 * 7776-word list would be more memorable, but its entropy claim rests on the
 * list being exactly what it claims (no duplicates, no near-duplicates, no
 * truncation in transit). Syllables give an entropy figure that is provable
 * from the code itself.
 *
 *   16 consonants x 4 vowels  = 64 syllables = exactly 6 bits each
 *   3 syllables per word                     = 18 bits per word
 *   5 words                                  = 90 bits
 *
 * 64 divides 256 exactly, so taking a random byte modulo 64 is unbiased.
 * Letters that are easily confused when read aloud or written down (c/q,
 * y, w, x) are left out.
 */
(function (global) {
  'use strict';

  var CONSONANTS = 'bdfghjklmnprstvz';   // 16
  var VOWELS = 'aeio';                   // 4
  var SYLLABLES_PER_WORD = 3;
  var BITS_PER_SYLLABLE = 6;

  function randomSyllable(byte) {
    // byte is 0..255; 64 syllables divide it evenly, so no modulo bias.
    var index = byte % 64;
    return CONSONANTS.charAt(index >> 2) + VOWELS.charAt(index & 3);
  }

  // Passphrases produced by generate() in this page. The "generated" verdict
  // is only true of these: text that merely LOOKS generated
  // ("bababa-bababa-...") is typed by a human and gets estimated like any
  // other.
  var issued = new Set();

  /**
   * generate(words) -> {text, bits}
   * Default 5 words, which is 90 bits — far beyond what any offline attack
   * reaches when it is also behind a memory-hard KDF.
   */
  function generate(words) {
    words = words || 5;
    var bytes = new Uint8Array(words * SYLLABLES_PER_WORD);
    global.crypto.getRandomValues(bytes);

    var out = [];
    for (var w = 0; w < words; w++) {
      var word = '';
      for (var s = 0; s < SYLLABLES_PER_WORD; s++) {
        word += randomSyllable(bytes[w * SYLLABLES_PER_WORD + s]);
      }
      out.push(word);
    }
    bytes.fill(0);
    var text = out.join('-');
    issued.add(text);
    return {
      text: text,
      bits: words * SYLLABLES_PER_WORD * BITS_PER_SYLLABLE
    };
  }

  /* ----------------------------------------------------------- estimate */

  // What attackers try first. Not exhaustive — no client-side list can be —
  // but these are the bases that most real passwords are built on, and they
  // are what a character-class count wildly overrates.
  var COMMON = new Set((
    'password passw0rd passwd pass letmein welcome admin administrator login ' +
    'iloveyou loveyou love lovely secret master dragon monkey shadow sunshine ' +
    'princess football baseball soccer hockey basketball superman batman ' +
    'trustno1 whatever freedom flower hello hellothere starwars pokemon ' +
    'summer winter spring autumn michael jennifer jordan charlie daniel ' +
    'thomas ashley jessica hunter ranger buster tigger killer computer ' +
    'internet google apple samsung iphone android facebook ' +
    'cookie cheese chocolate banana orange purple rainbow butterfly ' +
    'liverpool chelsea arsenal barcelona madrid ' +
    'qwerty azerty qwertz abc abcd abcdef default changeme test testing ' +
    'secure security private access money family friends forever ' +
    'correcthorsebatterystaple'
  ).split(' '));

  // Rows a finger slides along, and plain runs. Any 3+ character stretch of
  // these, forwards or backwards, is a pattern rather than a choice.
  var RUNS = [
    'qwertyuiop', 'asdfghjkl', 'zxcvbnm', 'qwertzuiop', 'azertyuiop',
    '1234567890', 'abcdefghijklmnopqrstuvwxyz', '1qaz2wsx3edc4rfv'
  ];

  // Character swaps people believe are clever.
  var LEET = { '@': 'a', '4': 'a', '8': 'b', '3': 'e', '1': 'i', '!': 'i',
               '0': 'o', '$': 's', '5': 's', '7': 't', '+': 't' };

  function log2(n) { return Math.log(n) / Math.LN2; }

  function deleet(text) {
    var out = '';
    for (var i = 0; i < text.length; i++) out += LEET[text[i]] || text[i];
    return out;
  }

  function isRun(lower) {
    if (lower.length < 3) return false;
    var reversed = lower.split('').reverse().join('');
    return RUNS.some(function (row) {
      return row.indexOf(lower) !== -1 || row.indexOf(reversed) !== -1;
    });
  }

  // "aaaa", "abab", "bababa": a short unit repeated.
  function isRepeat(lower) {
    for (var unit = 1; unit <= lower.length / 2; unit++) {
      if (lower.length % unit) continue;
      if (lower.slice(0, unit).repeat(lower.length / unit) === lower) return true;
    }
    return false;
  }

  // j q x z v k w make up about 4% of English letters but 27% of uniformly
  // random ones; vowels (with y) about 40% against 23%.
  function looksRandom(lower) {
    var rare = (lower.match(/[jqxzvkw]/g) || []).length / lower.length;
    var vowels = (lower.match(/[aeiouy]/g) || []).length / lower.length;
    return rare >= 0.15 || vowels < 0.2;
  }

  // Bits for one run of a single character class (letters, digits or other).
  function runBits(run) {
    var lower = run.toLowerCase();
    if (isRepeat(lower) || isRun(lower)) return 3 + log2(run.length);

    if (/^[a-z]+$/i.test(run)) {
      var upper = (run.match(/[A-Z]/g) || []).length;
      var caseBits = upper === 0 || upper === run.length ? 0
        : (upper === 1 && /^[A-Z]/.test(run) ? 1 : run.length);
      var perCharacter = run.length * log2(26);
      // Random letters (a password manager's output) are not words, and
      // capping them like words refused strong passwords. They give
      // themselves away by letters English rarely uses, or by having almost
      // no vowels; real words, run together or not, have neither.
      if (run.length >= 10 && looksRandom(lower)) return perCharacter + caseBits;
      // Otherwise treat it as a word from a large dictionary, unless it is so
      // short that counting characters is the smaller (more cautious) figure.
      var asWord = 14 + Math.max(0, run.length - 8) * 2;
      return Math.min(perCharacter, asWord) + caseBits;
    }
    if (/^[0-9]+$/.test(run)) {
      if (run.length === 4 && /^(19|20)\d\d$/.test(run)) return 7;   // a year
      return run.length * log2(10);
    }
    // Symbols. A lone one is almost always "!" or "." at the end.
    return run.length === 1 ? 4 : run.length * 5;
  }

  // Bits for one separator-free token: find any common word hiding in it
  // (even behind character swaps), price that as almost free, and estimate
  // what is left over run by run.
  function tokenBits(token) {
    if (!token) return 0;
    var plain = deleet(token.toLowerCase());
    for (var len = plain.length; len >= 4; len--) {
      for (var at = 0; at + len <= plain.length; at++) {
        if (COMMON.has(plain.substr(at, len))) {
          var capital = /[A-Z]/.test(token.substr(at, len)) ? 1 : 0;
          return 4 + capital +
            tokenBits(token.slice(0, at)) + tokenBits(token.slice(at + len));
        }
      }
    }
    var runs = token.match(/[a-zA-Z]+|[0-9]+|[^a-zA-Z0-9]+/g) || [];
    return runs.reduce(function (sum, run) { return sum + runBits(run); }, 0);
  }

  /**
   * estimate(text) -> {bits, verdict, advice}
   *
   * A deliberate under-estimate for anything that looks like language, and
   * honest about being a guess. Real attackers use dictionaries, leaked
   * password corpora and mangling rules; no client-side function models that
   * well. Treat it as a floor, never as a promise.
   */
  function estimate(text) {
    if (!text) return { bits: 0, verdict: 'empty', advice: 'Nothing entered yet.' };

    // Our own generated passphrases have a known, exact strength.
    if (issued.has(text)) {
      var words = text.split('-').length;
      return {
        bits: words * SYLLABLES_PER_WORD * BITS_PER_SYLLABLE,
        verdict: 'generated',
        advice: 'Generated here — this figure is exact, not an estimate.'
      };
    }

    var bits;
    var squashed = deleet(text.toLowerCase()).replace(/[^a-z0-9]/g, '');
    if (COMMON.has(squashed)) {
      bits = 4;   // the whole thing is a famous password or phrase
    } else {
      var tokens = text.split(/[\s\-_.,;:\/\\|]+/).filter(Boolean);
      var seen = new Set();
      bits = tokens.length > 1 ? 2 : 0;   // which separator, roughly
      tokens.forEach(function (token) {
        var key = deleet(token.toLowerCase());
        bits += seen.has(key) ? 1 : tokenBits(token);   // repeating a word adds ~nothing
        seen.add(key);
      });
    }
    bits = Math.round(bits);

    var verdict, advice;
    if (bits < 40) {
      verdict = 'weak';
      advice = 'An attacker with your file can try billions of these. Generate one instead.';
    } else if (bits < 60) {
      verdict = 'fair';
      advice = 'Survives casual attack, not a determined one. Longer is better.';
    } else if (bits < 80) {
      verdict = 'strong';
      advice = 'Good. Beyond reach of an ordinary offline attack.';
    } else {
      verdict = 'very strong';
      advice = 'Beyond brute force by any realistic means.';
    }
    return { bits: bits, verdict: verdict, advice: advice };
  }

  global.GLINTPassphrase = {
    generate: generate,
    estimate: estimate,
    SYLLABLE_COUNT: CONSONANTS.length * VOWELS.length,
    // Minimum estimated strength. A container also has a security key and
    // recovery shares behind it; a photo has only its passphrase, so it needs
    // more. (The generator gives 90.)
    MIN_BITS_CONTAINER: 40,
    MIN_BITS_PHOTO: 60
  };
})(typeof window !== 'undefined' ? window : globalThis);

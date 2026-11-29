Temporary, for PR #99's redesign measurement only (S0, S2, S2L on all four CI platforms). Removed before merge.

The gate's recorder fetches each Server Action's answer itself (Chromium drops some answer bodies from HARs at random); the strip case removes every answer body to measure each rule without A's recorded outcome.

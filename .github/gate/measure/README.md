Temporary, for PR #99's redesign measurement only (S0, S2, S2L on all four CI platforms). Removed before merge.

The gate's recorder fetches each Server Action's answer itself (Chromium drops some answer bodies from HARs at random); the strip case removes every answer body to measure each rule without A's recorded outcome.

porchlet.sh prints Porchlet's findings and decision logs only as ciphertext (PRIVATE-*-BLOB lines) for the thread's private key; private-pub.pem is that key's public half.

page.sh and porchlet.sh measure the page-comparison rule (M0 = current, M1 = what an answer shows: text and form values, JSON and flight leaf values) with S2, three recordings each. The gate workflow takes proto_accept and proto_page inputs on a manual run, for the same comparison on every gate job.

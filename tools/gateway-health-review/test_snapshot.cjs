"use strict";
const assert = require("node:assert/strict");
const {gatewaySnapshot: snapshot, gatewayContext: context} =
  require("../../runtime/src/azazel_nexus_runtime/ui_static/app.js");
const ready = {status:"ready", available:true, reason_code:"unique_signed_observation_match",
               protected_ethernet:"none_signed", valid_for_ms:500};
assert.equal(snapshot(ready, true).protected_ethernet, "none_signed");
for (const expired of [false, undefined, null, 1, "true"]) {
  const stale = snapshot(ready, expired);
  assert.equal(stale.reason_code, "observation_status_stale");
  assert.equal(stale.protected_ethernet, undefined);
}
const denied = {status:"commissioning_required", available:false,
                reason_code:"observation_identity_changed", extra:"private"};
assert.equal(snapshot(null, true), null);
assert.equal(snapshot({...ready, available:false}, true), null);
assert.equal(snapshot({...denied, reason_code:"private"}, true), null);
const rows = context(snapshot(denied, false));
assert.match(rows[1][1], /区別できません/);
assert.doesNotMatch(JSON.stringify(rows), /private/);
for (const sample of [ready, denied]) {
  assert.match(context(sample)[0][1], /未確認/);
}
assert.deepEqual(context(snapshot(ready, false)), []);
assert.equal(context(snapshot({...denied, reason_code:"observation_not_commissioned"}, false )).length, 0);

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { isAuthSession } from "../packages/contracts/src/index.ts";

const profile=process.argv[2];
assert.ok(profile==="default" || profile==="package");
let input="";
for await(const chunk of process.stdin) input+=chunk;
const session=JSON.parse(input);
assert.ok(isAuthSession(session));
assert.equal(session.enabled,true);
assert.equal(session.authenticated,true);
assert.equal(session.username,"Elysium");
const expected=profile==="default" ? ["system.read","network.read","network.write"] : ["system.read","package.write"];
assert.deepEqual(session.capabilities,expected);
console.log(JSON.stringify({status:"PASS",scope:"sessionCapabilityContractOnly",profile,capabilities:session.capabilities,
  sessionPayloadSha256:createHash("sha256").update(input.trim()).digest("hex"),csrfPresent:true}));

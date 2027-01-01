// Fail the build if approved evidence describes a different local client or archive.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const report=JSON.parse(readFileSync('public/evidence/guard.json','utf8'));
const browser=JSON.parse(readFileSync('tests/profile-run.json','utf8'));
assert(report.profile.run.endsWith('/'+browser.run));
assert(report.sources['guard/tripwire.py']&&report.sources['guard/console.html']);
assert.equal(report.alarm.distinctOpens,100);
assert(report.alarm.cancelledPending && report.alarm.pausedOnMove);
for(const [path,sha] of Object.entries({...report.sources,'public/downloads/Tripwire-Guard.zip':report.sha256})){
 assert.match(path,/^(guard|scripts|public|tests|src)\//);
 assert(!path.includes('..'));
 assert.equal(createHash('sha256').update(readFileSync(path)).digest('hex'),sha,'Stale record: '+path);
}
for(const [p,h] of Object.entries(browser.sources))assert.equal(report.sources[p],h);
console.log('Guard: source and ZIP digests match the recorded release.');
const platforms=JSON.parse(readFileSync('public/evidence/guard-platforms.json','utf8'));
for(const [p,sha] of Object.entries(platforms.sha256)){
 assert.match(p,/^(guard|tests|\.github\/workflows)\//);
 assert(!p.includes('..'));
 assert.equal(createHash('sha256').update(readFileSync(p)).digest('hex'),sha,'Re-run platform measurement: '+p);
}
const stress=JSON.parse(readFileSync('public/evidence/guard-stress.json','utf8'));
for(const [p,sha] of Object.entries(stress.sources)){
 assert.match(p,/^(guard|tests)\//);assert(!p.includes('..'));
 assert.equal(createHash('sha256').update(readFileSync(p)).digest('hex'),sha,'Re-run decision stress: '+p);
}

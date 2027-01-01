import stress from "../../../public/evidence/guard-stress.json";
import local from "../../../public/evidence/guard-local-window.json";
import platform from "../../../public/evidence/guard-platforms.json";
import r from "../../../public/evidence/guard.json";
export const metadata={title:"Tripwire Guard · Engineering test report"};
const repo="https://github.com/brasul1410-netizen/steady-tripwire";
export default function Results(){
 const n=r.observationsPerDuration;
 return <div className="guardSite gdoc">
 <div className="micro">Tripwire Guard / {r.release} / Engineering report</div>
 <h1>What stopped. <em>What slipped through.</em></h1>
 <p className="intro">Can an operator stop a request before it reaches an app? Can a user control what an AI client gets and spot an unexpected file opening? We tested each control separately, using synthetic data and disposable processes.</p>
 <div className="gactions"><a href="/evidence/guard.json" download className="gmain">Download test record ↓</a><a href="/guard">Setup &amp; limits →</a></div>
 <small>{r.timeUTC.replace("T"," · ").split("+")[0]} UTC · {r.environment.os} · Python {r.environment.python} · Node {r.environment.node}</small>
 <div className="gcells">
 <article><span>Approval policy</span><b>{r.guard.length}/{r.guard.length}</b>Python tests passed</article>
 <article><span>Browser lock</span><b>{r.profile.blockedCases}/8</b>denied requests kept off the test server</article>
 <article><span>Windows · normal polling</span><b>{platform.hosts.Windows.coverage.normal.byProcess}/100</b>short file opens observed</article>
 </div>
 <section className="paper"><h2>01　What reached the application?</h2>
 <p>A read-only Python gateway faced {r.ingress.policyCases} policy combinations of method, route, body, query and routing header. It denied {r.ingress.policyDenied} and allowed two as planned. A separate loopback HTTP test sent seven requests. The wrapped handler received exactly {r.ingress.httpAccepted} permitted reads. {r.ingress.httpPrevented} denials included a protected route and a temporary hold following repeated refusals.</p>
 <p>This covers an explicitly wrapped service. The Tripwire website uses a separate route and method policy for its API. On a local production build we checked eight refusals and three permitted reads against that API. Neither filter identifies who sent a request or prevents every abuse of a permitted route.</p></section>
 <section className="paper"><h2>02　Who controls the data?</h2>
 <p>A client requested an excerpt over a real local MCP connection. We checked the text on the owner’s screen, denied it, approved the next request and checked the returned string. A repeat read failed. While one decision was pending, 24 additional requests were denied. Pausing, withdrawal, expiry and reusing a decision were checked separately.</p>
 <p>The policy test enumerated {r.planCases} ordered three-step plans from nine operations, with one pinned alias. The preview evaluated eligibility without authorizing any action. Drafts stayed local. The default broker has no payment, file browsing or upload capability.</p>
 <p>The extended test enumerated {stress.fiveSteps.toLocaleString("en-US")} five-step plans with the same single alias. Across {stress.decisions.sessions} pending reads we submitted {stress.decisions.approvalSubmissions.toLocaleString("en-US")} approval attempts. Each of 100 eligible requests released once. All 500 sessions with a prior pause, withdrawal, stop, rejection or denied hook call withheld the excerpt. These are repeated policy tests, not independent attacks. <a href="/evidence/guard-stress.json" download>Decision record ↓</a></p>
 <p>{r.sdk} We tested hook responses with synthetic inputs only. An agent with other independent tools or privileges may act outside Guard.</p></section>
 <section className="paper"><h2>03　Did data reach an external system?</h2>
 <p>In {r.offline.runs} isolated Docker runs a synthetic worker completed a text task. The fixture could not see the host file at the supplied path, write to the container root or see the host marker variable. It reported only the loopback interface. This measured a specific container configuration. It did not test a hostile image, arbitrary desktop applications or all network paths. <a href={r.offline.run}>Offline test ↗</a></p>
 <p>In an empty {r.profile.browser} profile, the extension blocked HTTP and HTTPS under lock. With one HTTPS exception, it still blocked POST, PUT, DELETE and PATCH, a subdomain and the destination of a cross-host redirect. The local server received {r.profile.positiveReceipts} expected requests, including the redirect origin. We checked the server log and the browser outcome.</p>
 <p>An allowed GET can still carry data. This test did not cover all protocols, service workers, authenticated accounts or an agent with browser administration rights. <a href={r.profile.run}>View the public Chrome run ↗</a></p></section>
 <section className="paper"><h2>04　How much does polling miss?</h2>
 <p>Two GitHub runners each opened 200 distinct files in a disposable child process. Every file was held open for a requested 40 ms. We varied the gap between openings, sampled the first 100 in focused mode, then waited for normal polling before the next 100. These are counts per 100 attempts.</p>
 <table className="platforms"><thead><tr><th>Signal</th><th>Focused</th><th>Normal</th></tr></thead>
 <tbody>{Object.entries(platform.hosts).map(([os,v])=><tr key={os}><td>{os} process</td><td>{v.coverage.focused.byProcess}</td><td>{v.coverage.normal.byProcess}</td></tr>)}
 <tr><td>Linux folder</td><td>{platform.hosts.Linux.coverage.focused.byFolder}</td><td>{platform.hosts.Linux.coverage.normal.byFolder}</td></tr></tbody></table>
 <p>Focused sampling runs for the first minute and while a read decision is pending. It slows under load. Normal intervals are longer. On a third, local Linux machine, the same process test caught {local.coverage.focused.byProcess}/100 in focused mode and {local.coverage.normal.byProcess}/100 in normal mode. The folder alarm saw {local.coverage.focused.byFolder}/100 and {local.coverage.normal.byFolder}/100 respectively. Results vary by machine. Do not rely on polling to prevent a read. The Linux folder alarm has no equivalent in this Windows build.</p>
 <p>An <a href="https://github.com/brasul1410-netizen/steady-tripwire/actions/runs/53080219389">earlier build</a> on Windows saw 82 focused and 13 normal openings per 100. Its Ubuntu process saw 100 and 42. Keep the runs separate. They illustrate timing variability.</p>
 <p>Both runners passed the 24 core tests and a local MCP client session. In three held-open trials each, we observed both a file outside the expected directory and a loopback peer. Guard paused further releases. Elapsed milliseconds from the fixture signal to both observations</p>
 <code>Windows · {platform.hosts.Windows.observerMs.join(" / ")} ms<br/>Linux · {platform.hosts.Linux.observerMs.join(" / ")} ms</code>
 <p><a href={platform.workflow}>Platform runs ↗</a> · <a href="/evidence/guard-platforms.json" download>CI measurements ↓</a> · <a href="/evidence/guard-local-window.json" download>Local measurements ↓</a></p></section>
 <section className="paper"><h2>05　What changes with file lifetime?</h2>
 <p>In another Linux run, one child process held open 32 temporary files for four requested durations, with varying gaps. The first bar in each pair shows process polling. The second shows the independent Linux folder alarm in the same focused run. A file can open and close between samples.</p>
 {Object.entries(r.sampleMs).map(([ms,v])=><div key={ms} className="pair"><b>{ms} ms</b><div className="meter"><span>Process</span><div><i style={{width:100*v/n+"%"}}/></div><b>{v}/{n}</b></div>
 <div className="meter"><span>Folder</span><div><i style={{width:100*r.folderMs[ms as keyof typeof r.folderMs]/n+"%",background:"#4065c6"}}/></div><b>{r.folderMs[ms as keyof typeof r.folderMs]}/{n}</b></div></div>)}
 <p>A second process opened and immediately closed {r.alarm.distinctOpens} different files with no deliberate wait. The folder alarm recorded all {r.alarm.distinctOpens} distinct names, cancelled a pending release and paused again when the watched directory moved. It cannot identify the opener. Only direct children are covered. Events may merge, and other file systems can behave differently.</p>
 <p>In three further runs the process opened an out-of-scope file and a loopback connection. Guard paused approvals in all three. The measurements below show elapsed milliseconds from the test signal to the first observed state containing both signals. They exclude browser repaint time.</p>
 <code>{r.observer}</code>
 <p>These are three observations on one machine. Scheduling, OS visibility and workload matter. Polling does not prevent a file from opening. A connection and an open file do not prove a transfer. Guard does not inspect network payloads.</p></section>
 <section className="paper"><h2>06　Can a reviewer reproduce it?</h2>
 <p>{r.webTests} Node tests passed, including a paired comparison that checks missing cases against a separately supplied plan. The local console ran through real browser interactions and a local stdio client at {r.consoleChromium.join(", ")} px. No off-device HTTP requests were observed from the console in these walks. A separate website walk checked 54 page and width combinations with 358 assertions, including the offline field kit.</p>
 <p>Use the <a href={repo+"/tree/main"}>source repository</a> with Python, Node, Chromium and the packages below. The report generator requires Linux. It reruns the local suite and checks the browser extension files against the separately recorded Chrome job. Sampling counts and times vary.</p>
 <code>{"npm ci\npython -m pip install mcp==1.29.0 psutil==7.2.2\nnpx playwright install chromium\npython scripts/guard-report.py\npython tests/guard-short.py\npython tests/guard-stress.py"}</code>
 <p>SHA-256 of <a href="/downloads/Tripwire-Guard.zip" download>Tripwire-Guard.zip</a></p><code>{r.sha256}</code>
 <p>{r.scope} No financial services, actual customer records or provider retention practices were tested. No guaranteed coverage of future threats.</p></section>
 </div>
}

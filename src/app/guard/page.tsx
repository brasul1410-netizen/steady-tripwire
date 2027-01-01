import report from "../../../public/evidence/guard.json";

export const metadata={title:"Set up Tripwire Guard · Local research preview"};
export default function Setup(){
 return <div className="guardSite gdoc">
 <div className="micro">Tripwire Guard / {report.release} / Setup</div>
 <h1>Get your first <em>decision.</em></h1>
 <p className="intro">Use a fictional brief and a private test profile. You can try the approval flow without connecting an AI model, a bank or a mailbox.</p>
 <div className="gactions"><a className="gmain" href="/downloads/Tripwire-Guard.zip" download>Download Guard ↓</a><a href="/results">Test record ↗</a></div>
 <section className="paper"><h2>01　Start paused</h2>
 <ol><li>Install Python 3.10 or later from <a href="https://www.python.org/downloads/">python.org</a>. Unzip Guard to a private folder. Review the included START_HERE.md in English or Russian.</li>
 <li>Windows · Double-click Start-Windows.cmd. On macOS or Linux, open a terminal in the folder and run <code>python3 -I tripwire.py</code></li>
 <li>Keep the terminal open. The private console opens on your computer. Never share its address, screenshots of the setup panel or session files.</li>
 <li>Click <b>Use sample</b>, pin the brief and start approvals. Preview a read followed by a send. Click <b>Test a read locally</b> and deny once. Try again and approve. The local test discards the text. Stop the session and start fresh.</li></ol>
 </section>
 <section className="paper"><h2>02　Connect just one client</h2>
 <p>Open <b>Connect one MCP client</b> in the local console. Use the temporary configuration in a trusted client with other tools disabled. It uses the Model Context Protocol (MCP). A separate, optional Claude Code hook asks the host to block direct tools when the host invokes it. Verify using a disposable file first.</p>
 <p>Ask the client to preview a read of the brief and a draft. Request the brief, approve one excerpt and inspect the local draft. The client may transmit any approved text to its provider. Never use sensitive data in this preview.</p>
 <p>Approvals expire after 45 seconds. Each alias can be read once, up to two releases per session, 4 KiB per excerpt and 6 KiB total. Stop session or press Ctrl+C to end access. Closing the tab alone leaves the service running for up to 30 minutes.</p></section>
 <section className="paper"><h2>03　Watch a process you own</h2>
 <p>Optional. Install the operating system observer in the Python environment used to launch Guard. Use a virtual environment if needed.</p>
 <code>python -m pip install psutil==7.2.2</code>
 <p>Restart Guard. Open <b>Observe my process</b>, enter the process ID from your task manager and the full path to the expected folder. Select <b>Start observation</b>. Keep auto-pause on. A file outside that folder, a connected peer or detected loss of visibility can suspend Guard approvals. Even a normal local connection may trigger a pause.</p>
 <p>Windows may report legitimate resources such as language libraries outside the folder. Check the exact file and process before acknowledging a known resource. This exception ends if Guard sees the file disappear or you detach.</p>
 <p><b>Linux only · Folder alarm.</b> Choose one restricted local directory you own. A direct file open by any process pauses Guard. The event cannot identify the opener. Nested folders are outside scope. Detach after checking the alert.</p>
 <p>Guard samples more frequently in the first minute and while an approval is pending. The operating system may omit files. Short actions can fall between samples. This feature cannot terminate the process, stop an independent transfer or prove that a file was sent.</p></section>
 <section className="paper"><h2>04　Restrict a dedicated browser profile</h2>
 <p>Optional. Create an empty Chrome profile. Keep personal accounts signed out. Open the Extensions page, turn on Developer mode, choose Load unpacked and select the extracted <b>browser</b> folder. Pin the extension. It starts off. Close existing connections before testing.</p>
 <p>Select <b>Block web requests</b> before starting an agent. Confirm the lock and try to open a harmless page. The lock affects every tab in that profile and persists after restart. The optional exception list permits GET and HEAD to specific HTTPS hosts. Even a GET can carry data in a URL.</p>
 <p>The extension cannot cover other apps, other profiles, established channels, WebRTC or all browser traffic. Use <b>Turn protection off</b> or remove it when finished. The agent must not control the browser’s security settings.</p></section>
 <section className="paper"><h2>05　Protect a public endpoint</h2>
 <p>For operators of a dedicated read-only Python web service. Wrap your WSGI application with the included PublicBoundary module. List public routes explicitly and give protected routes recognizable, non-sensitive labels. Only reviewed public reads should reach the app. Serve only the wrapped application. See START_HERE.md for setup, request limits and proxy considerations.</p>
 <p>The web demo has its own API policy. It checks routes, methods and selected headers. Installing the local app alone cannot shield a separate server. Neither policy detects every attack or identifies the caller as an AI system.</p></section>
 <section className="paper"><h2>06　Run a local worker offline</h2>
 <p>For a reviewed Linux container image with a text-only task and a trusted local Docker Engine, use offline.py with its full local image ID and a fictional excerpt on standard input. The worker has a read-only root and temporary storage, no shared host files and no external network. No remote model can run in this mode.</p>
 <p>The separate console can report rejected incoming requests and a requested WebFetch hostname when the hook runs. It cannot identify every file an isolated process attempted to open or prove where its output went.</p></section>
 <section className="paper"><h2>Check the download</h2><p>SHA-256 for Tripwire-Guard.zip</p><code>{report.sha256}</code><p>Compare locally using Get-FileHash on Windows or shasum -a 256 on macOS. Read the <a href="/results">test report</a> before relying on a feature.</p></section>
 </div>
}

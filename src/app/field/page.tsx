export const metadata={title:"Offline source protection · Steady Tripwire"};
export default function Page(){
 const file="/downloads/tripwire-field.html";
 return <div className="lab"><div className="twin"><div>
  <div className="kicker">Field kit / English + Українська</div>
  <h1>Protect the people <em>behind the inbox.</em></h1>
  <p>A source contacts your newsroom. Before you let an assistant handle that mailbox, find out if the same app can read, change or send mail. Compare permissions before and after a change.</p>
  <div className="actions"><a className="solid" href={file}>Open the kit →</a><a className="line" href={file} download>Save offline ↓</a></div>
  <p lang="uk">Перевірте дозволи помічника без підключення пошти. Завантажте файл і відкрийте його офлайн. Виберіть «Українська».</p>
 </div><section className="screen">
  <div className="kicker">Try this fictional example</div><h2>One extra permission.</h2>
  <ol><li>Open the kit. Select <b>Mail.Read</b>. Remember the selection for comparison.</li><li>Add <b>Mail.Send</b>. The same assistant could now speak in your name.</li><li>Clear the example. For a real review, consult the account’s access settings on a trusted device. Never enter source material.</li></ol>
  <div className="note">Permission names only. No mailbox connection. No automatic revocation. A read-only assistant can still disclose sensitive content.</div>
 </section></div>
 <section className="screen"><h2>Keep this check off the network.</h2><p>Save the standalone HTML file, disconnect, then open it locally in a browser. Answers stay in memory until reset or navigation. A normal visit to the hosted file contacts the website. Opening an external reference or printing a copy is your decision.</p>
 <p>Scope coverage is limited to the listed Gmail and Microsoft Graph permissions. This is a declared-access review. Tenant policies, delegation, other apps, spyware and previous data copies are outside its view.</p>
 <a href="https://developers.google.com/workspace/gmail/api/auth/scopes">Google scope reference ↗</a> · <a href="https://learn.microsoft.com/en-us/graph/permissions-reference">Microsoft permissions ↗</a></section>
 </div>
}

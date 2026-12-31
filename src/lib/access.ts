// Capabilities of the selected scopes, not a claim about effective tenant permissions.
// h = headers/basic data, r = bodies, d = drafts, w = changes to mailbox, s = outbound mail.
export const scopes = {
  "gmail.metadata":"h", "gmail.readonly":"hr", "gmail.send":"s", "gmail.compose":"ds",
  "gmail.modify":"hrdws", "https://mail.google.com/":"hrdws",
  "Mail.ReadBasic":"h", "Mail.Read":"hr", "Mail.ReadWrite":"hrdw", "Mail.Send":"s",
  "unknown":"?"
} as const;
export function access(values:unknown){
  if(!Array.isArray(values)||values.length>40||values.some(v=>typeof v!=="string"))throw Error("Select permission names only.");
  const flags=new Set(values.flatMap(v=>Object.hasOwn(scopes,v)?[...scopes[v as keyof typeof scopes]]:["?"]));
  const rights=["h","r","d","w","s"].filter(f=>flags.has(f));
  const unknown=!values.length||flags.has("?");
  const review=unknown?"unresolved":flags.has("r")&&flags.has("s")?"both":flags.has("s")?"send":flags.has("w")?"write":flags.has("r")?"body":"metadata";
  return {unknown,rights,review};
}

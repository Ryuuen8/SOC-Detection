export const TACTICS = [
  ['Reconnaissance','TA0043','2001–2005'],['Initial Access','TA0001','1001–1999'],['Execution','TA0002','1001–8604'],['Persistence','TA0003','1001–8604'],['Privilege Escalation','TA0004','1001–8604'],['Defense Evasion','TA0005','1001–8604'],['Credential Access','TA0006','1001–1008'],['Discovery','TA0007','3001–3003 / 5001'],['Lateral Movement','TA0008','1001–8604'],['Collection','TA0009','1001–8604'],['Command & Control','TA0011','1001–8604'],['Exfiltration','TA0010','1001–8604'],['Impact','TA0040','1001–8604'],
].map(([name,id,rules])=>({name,id,rules}))
export const severityName = n => n >= 15 ? 'CRITICAL' : n >= 11 ? 'HIGH' : n >= 7 ? 'MEDIUM' : n >= 4 ? 'LOW' : 'INFO'

/* Normalize a tactic label into a comparable slug so rule/sighting data that
 * stores tactics as "command-and-control" or "command_and_control" still
 * matches the display name "Command & Control" (TA0011). */
export const tacticKey = name => String(name||'')
  .toLowerCase()
  .replace(/&/g, 'and')
  .replace(/[^a-z0-9]+/g, '-')
  .replace(/-+/g, '-')
  .replace(/^-|-$/g, '')

export const matchTactic = (value, name) => {
  const valueText=String(value||'')
  const nameText=String(name||'')
  const tactic=TACTICS.find(item=>item.id.toLowerCase()===nameText.toLowerCase()||tacticKey(item.name)===tacticKey(nameText))
  if(tactic)return valueText.toLowerCase()===tactic.id.toLowerCase()||tacticKey(valueText)===tacticKey(tactic.name)
  return tacticKey(valueText)===tacticKey(nameText)
}

export const tacticById = id => TACTICS.find(t => t.id === id)
export const tacticByName = name => TACTICS.find(t => matchTactic(t.name, name))

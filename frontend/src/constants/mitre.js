export const TACTICS = [
  ['Reconnaissance','TA0043','2001–2005'],['Initial Access','TA0001','1001–1999'],['Execution','TA0002','1001–8604'],['Persistence','TA0003','1001–8604'],['Privilege Escalation','TA0004','1001–8604'],['Defense Evasion','TA0005','1001–8604'],['Credential Access','TA0006','1001–1008'],['Discovery','TA0007','3001–3003 / 5001'],['Lateral Movement','TA0008','1001–8604'],['Collection','TA0009','1001–8604'],['Command & Control','TA0011','1001–8604'],['Exfiltration','TA0010','1001–8604'],['Impact','TA0040','1001–8604'],
].map(([name,id,rules])=>({name,id,rules}))
export const severityName = n => n >= 15 ? 'CRITICAL' : n >= 11 ? 'HIGH' : n >= 7 ? 'MEDIUM' : n >= 4 ? 'LOW' : 'INFO'
